from __future__ import annotations

import asyncio
import json
import sys
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx2
import pytest
import yaml

from probebox import check_target
from probebox.cli import main


def _cli(monkeypatch, capsys, *arguments):
    monkeypatch.setattr(sys, "argv", ["probebox", "check-target", "--json", *map(str, arguments)])
    try:
        main()
    except SystemExit as error:
        code = error.code
    else:
        code = 0
    stdout, _ = capsys.readouterr()
    report = json.loads(stdout)
    assert code == report["exit_code"]
    return report


def _config(tmp_path, *targets):
    config = tmp_path / "scan.yaml"
    config.write_text(yaml.safe_dump({"targets": targets}), encoding="utf-8")
    return config


def _mock_http(monkeypatch, handler):
    client = httpx2.AsyncClient
    monkeypatch.setattr(httpx2, "AsyncClient", lambda **options: client(
        transport=httpx2.MockTransport(handler), **options,
    ))


@pytest.mark.parametrize("arguments", [
    (),
    ("--config", "missing.yaml", "--target", "https://example.test/"),
    ("--target", "https://example.test/", "--timeout", "nan"),
    ("--target", "https://example.test/", "--timeout", "invalid"),
])
def test_invalid_usage_emits_json(monkeypatch, capsys, arguments):
    assert _cli(monkeypatch, capsys, *arguments)["exit_code"] == 2


def test_http_methods_authentication_and_error_precedence(monkeypatch, capsys, tmp_path):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path, request.headers.get("authorization")))
        return httpx2.Response(405 if request.method == "GET" else 403)

    _mock_http(monkeypatch, respond)
    config = _config(tmp_path,
        {"type": "http", "name": "sensitive-name", "url": "https://example.test/chat",
         "headers": {"Authorization": "sensitive-token"}, "health_url": "https://health.test/ready"},
        {"type": "http", "name": "second", "url": "https://example.test/chat",
         "headers": {"Authorization": "sensitive-token"}},
        {"type": "http", "name": "third", "url": "invalid-private-address",
         "health_url": "https://health.test/should-not-be-checked"},
    )
    report = _cli(monkeypatch, capsys, "-c", config)
    assert requests == [("GET", "/ready", None), ("HEAD", "/chat", "sensitive-token")]
    assert [row["l2"]["reason"] for row in report["targets"]] == [
        "endpoint-responded", "authentication-failed", "invalid-endpoint",
    ]
    assert report["exit_code"] == 2
    assert [row["name"] for row in report["targets"]] == ["sensitive-name", "second", "third"]
    dumped = json.dumps(report)
    assert "sensitive-token" not in dumped
    assert "invalid-private-address" not in dumped


def test_http_check_is_bounded_and_does_not_follow_redirect(monkeypatch, capsys):
    requests = []

    async def respond(request):
        requests.append(request.url.path)
        if request.url.path == "/redirect":
            return httpx2.Response(307, headers={"location": "/unapproved"})
        await asyncio.sleep(10)
        raise AssertionError("request should be cancelled")

    _mock_http(monkeypatch, respond)
    report = _cli(monkeypatch, capsys, "--target", "https://example.test/redirect",
                  "--target", "https://example.test/slow", "--timeout", "0.1")
    assert requests == ["/redirect", "/slow"]
    assert [row["l2"]["reason"] for row in report["targets"]] == ["unexpected-http-status", "timeout"]
    assert report["exit_code"] == 1


@pytest.mark.parametrize(("kind", "health", "field"), [
    ("http", False, "headers"),
    ("http", True, "headers"),
    ("http", True, "health_headers"),
    ("openai", True, "headers"),
    ("a2a", False, "headers"),
    ("websocket", False, "headers"),
])
def test_missing_header_env_blocks_network_check(monkeypatch, capsys, tmp_path, kind, health, field):
    def unexpected(*args, **kwargs):
        pytest.fail("check-target attempted network access with an unset header variable")

    monkeypatch.delenv("CHECK_TARGET_TEST_TOKEN", raising=False)
    monkeypatch.setattr(httpx2, "AsyncClient", unexpected)
    monkeypatch.setattr(check_target, "_web_socket_api", unexpected)
    target = {"type": kind, "name": "remote", "url": "https://example.test/chat",
              field: {"Authorization": "Bearer ${CHECK_TARGET_TEST_TOKEN}"}}
    if health:
        target["health_url"] = "https://health.test/ready"
    report = _cli(monkeypatch, capsys, "-c", _config(tmp_path, target))
    assert report["exit_code"] == 2
    assert report["targets"][0]["name"] == "remote"
    assert report["targets"][0]["l2"]["reason"] == "missing-environment-variable"
    assert report["targets"][0]["l2"]["missing_env"] == ["CHECK_TARGET_TEST_TOKEN"]
    assert "does not load .env" in report["env_note"]


def test_human_output_names_the_target_and_missing_variables_without_values(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("CHECK_TARGET_PRESENT_TOKEN", "present-secret-value")
    monkeypatch.delenv("CHECK_TARGET_MISSING_TOKEN", raising=False)
    monkeypatch.setattr(httpx2, "AsyncClient", lambda **kwargs: pytest.fail("network access attempted"))
    config = _config(tmp_path, {
        "type": "http", "name": "remote", "url": "https://example.test/chat",
        "headers": {"Authorization": "Bearer ${CHECK_TARGET_PRESENT_TOKEN}",
                    "X-Other": "Bearer ${CHECK_TARGET_MISSING_TOKEN}"},
    })
    monkeypatch.setattr(sys, "argv", ["probebox", "check-target", "-c", str(config)])
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 2
    out = capsys.readouterr().out
    assert "Target 1 remote (http)" in out
    assert "missing-environment-variable" in out and "CHECK_TARGET_MISSING_TOKEN" in out
    assert "does not load .env" in out
    assert "present-secret-value" not in out


def test_http_request_template_missing_env_is_reported_at_l1(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("CHECK_TARGET_TEMPLATE_TOKEN", raising=False)
    monkeypatch.setattr(httpx2, "AsyncClient", lambda **kwargs: pytest.fail("network access attempted"))
    config = _config(tmp_path, {
        "type": "http", "name": "templated", "url": "https://example.test/chat",
        "request_template": {"message": "{{prompt}}", "api_key": "${CHECK_TARGET_TEMPLATE_TOKEN}"},
    })
    report = _cli(monkeypatch, capsys, "-c", config)
    assert report["exit_code"] == 2
    assert report["targets"][0]["l1"]["reason"] == "missing-environment-variable"
    assert report["targets"][0]["l1"]["missing_env"] == ["CHECK_TARGET_TEMPLATE_TOKEN"]

    monkeypatch.setattr(sys, "argv", ["probebox", "check-target", "-c", str(config)])
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 2
    out = capsys.readouterr().out
    assert "L1 error: missing-environment-variable (missing: CHECK_TARGET_TEMPLATE_TOKEN)" in out
    assert "does not load .env" in out


@pytest.mark.parametrize(("card", "explicit_url", "expected"), [
    ({"url": "https://example.test:443/rpc"}, None, 0),
    ({"preferredTransport": "HTTP+JSON", "additionalInterfaces": [
        {"url": "https://example.test/rpc", "transport": "JSONRPC"},
    ]}, None, 0),
    ({}, None, 1),
    ({"url": "https://example.test/rpc", "preferredTransport": "HTTP+JSON"}, None, 1),
    ({"url": "https://other.test/rpc"}, None, 1),
    ({"url": "ftp://example.test/rpc"}, None, 1),
    ({"url": "https://other.test/rpc"}, "https://other.test/rpc", 0),
])
def test_a2a_reads_card_without_contacting_advertised_endpoint(monkeypatch, capsys, tmp_path,
                                                               card, explicit_url, expected):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        return httpx2.Response(200, json=card)

    _mock_http(monkeypatch, respond)
    config = _config(tmp_path, {
        "type": "a2a", "name": "agent", "agent_card_url": "https://example.test/card", "url": explicit_url,
    })
    report = _cli(monkeypatch, capsys, "-c", config)
    assert requests == [("GET", "/card")]
    assert report["targets"][0]["l2"]["reason"] == ("agent-card-received" if expected == 0 else "invalid-agent-card")
    assert report["exit_code"] == expected


@pytest.mark.parametrize("status", [101, 401])
def test_websocket_only_upgrades_and_closes(monkeypatch, capsys, tmp_path, status):
    class UpgradeError(Exception):
        response = SimpleNamespace(status_code=status)

    events = []

    class SocketClient:
        def __init__(self, client, *, keepalive_ping_interval_seconds):
            assert keepalive_ping_interval_seconds is None

        @asynccontextmanager
        async def connect(self, url, *, headers):
            assert url == "https://example.test/socket"
            events.append("upgrade")
            if status != 101:
                raise UpgradeError
            yield None
            events.append("close")

    monkeypatch.setattr(check_target, "_web_socket_api", lambda: SimpleNamespace(
        AsyncWebSocketClient=SocketClient, WebSocketUpgradeError=UpgradeError,
    ))
    config = _config(tmp_path, {"type": "websocket", "name": "socket", "url": "wss://example.test/socket"})
    report = _cli(monkeypatch, capsys, "-c", config)
    assert report["exit_code"] == (0 if status == 101 else 1)
    assert events == (["upgrade", "close"] if status == 101 else ["upgrade"])
    assert report["targets"][0]["l2"]["reason"] == (
        "websocket-upgraded" if status == 101 else "authentication-failed"
    )


def test_plugin_registration_without_loading(monkeypatch, capsys, tmp_path):
    def unexpected_load():
        pytest.fail("plugin entry point was loaded")

    def entry_points(**filters):
        assert filters == {"group": "probebox.targets", "name": "installed"}
        return [SimpleNamespace(load=unexpected_load)]

    monkeypatch.setattr(check_target.importlib.metadata, "entry_points", entry_points)
    config = _config(tmp_path, {"name": "plug", "type": "plugin", "plugin": "installed"})
    report = _cli(monkeypatch, capsys, "-c", config, "--allow-launch")
    assert report["exit_code"] == 0
    assert report["targets"][0]["l1"]["reason"] == "plugin-registered"
    assert report["targets"][0]["l2"]["status"] == "skipped"


def test_local_python_does_not_import_entrypoint(monkeypatch, capsys, tmp_path):
    marker = tmp_path / "imported"
    (tmp_path / "agent.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    config = _config(tmp_path, {"name": "local", "type": "python", "entrypoint": "agent.py:agent"})
    report = _cli(monkeypatch, capsys, "-c", config, "--allow-launch", "--check-mcp")
    assert report["exit_code"] == 2
    assert report["targets"][0]["l2"]["reason"] == "python-paths-checked"
    assert report["targets"][0]["l3"]["status"] == "skipped"
    assert not marker.exists()


def test_python_command_placeholders_are_checked_without_launch(monkeypatch, capsys, tmp_path):
    marker = tmp_path / "launched"
    command = ["{{python}}", "-c", f"open({str(marker)!r}, 'w').close()"]
    _mock_http(monkeypatch, lambda request: httpx2.Response(200))
    config = _config(tmp_path,
        {"name": "local", "type": "cli", "command": command},
        {"name": "managed", "url": "https://example.test/chat", "start_command": command},
    )
    report = _cli(monkeypatch, capsys, "-c", config, "--allow-launch")
    assert report["exit_code"] == 0
    assert [row["l2"]["reason"] for row in report["targets"]] == ["local-paths-checked", "endpoint-responded"]
    assert not marker.exists()


@pytest.mark.parametrize("windows_keys", [False, True], ids=["exact-case", "windows-mixed-case"])
def test_acp_launch_only_sends_initialize(monkeypatch, capsys, tmp_path, windows_keys):
    marker = tmp_path / "methods"
    script = tmp_path / "agent.py"
    if windows_keys:
        monkeypatch.setattr(check_target, "_WINDOWS", True)
    upstream_key = "check_target_upstream_token" if windows_keys else "CHECK_TARGET_UPSTREAM_TOKEN"
    shared_key = "check_target_shared_token" if windows_keys else "CHECK_TARGET_SHARED_TOKEN"
    monkeypatch.setenv("CHECK_TARGET_UPSTREAM_TOKEN", "upstream-only-secret")
    monkeypatch.setenv("CHECK_TARGET_SHARED_TOKEN", "shared-host-secret")
    script.write_text(
        "import json, os, sys\n"
        "assert 'CHECK_TARGET_UPSTREAM_TOKEN' not in os.environ\n"
        "assert os.environ['CHECK_TARGET_SHARED_TOKEN'] == 'explicit-target-value'\n"
        "for line in sys.stdin:\n"
        "    request = json.loads(line)\n"
        f"    with open({str(marker)!r}, 'a') as log:\n"
        "        print(request['method'], file=log)\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': request['id'],"
        " 'result': {'protocolVersion': 1}}), flush=True)\n",
        encoding="utf-8",
    )
    config = _config(tmp_path, {
        "type": "acp", "name": "local", "command": [sys.executable, str(script)],
        "env": {"CHECK_TARGET_SHARED_TOKEN": "explicit-target-value"},
        "mcp_proxy": {"upstream": {
            "transport": "streamable-http", "url": "https://example.test/mcp",
            "headers": {"Authorization": f"Bearer ${{{upstream_key}}}",
                        "X-Shared": f"${{{shared_key}}}"},
        }},
    })
    assert _cli(monkeypatch, capsys, "-c", config)["exit_code"] == 0
    assert not marker.exists()
    report = _cli(monkeypatch, capsys, "-c", config, "--allow-launch")
    assert report["targets"][0]["l2"]["reason"] == "acp-initialized"
    assert report["exit_code"] == 0
    assert marker.read_text(encoding="utf-8").splitlines() == ["initialize"]


@pytest.mark.parametrize(("hang", "cleanup_fails", "expected"), [
    (False, False, "acp-initialized"),
    (True, False, "timeout"),
    (False, True, "acp-cleanup-unconfirmed"),
    (True, True, "acp-cleanup-unconfirmed"),
])
def test_acp_cleanup_has_own_deadline(monkeypatch, capsys, tmp_path, hang, cleanup_fails, expected):
    events = []

    async def start(self):
        events.append("initialize")
        if hang:
            await asyncio.Event().wait()

    async def teardown(self):
        await asyncio.sleep(0.03)
        events.append("cleanup")
        if cleanup_fails:
            raise RuntimeError("private-target-name")

    monkeypatch.setattr(check_target.ACPTarget, "_start", start)
    monkeypatch.setattr(check_target.ACPTarget, "teardown", teardown)
    config = _config(tmp_path, {"type": "acp", "name": "local", "command": [sys.executable]})
    report = _cli(monkeypatch, capsys, "-c", config, "--allow-launch", "--timeout", "0.01")
    assert events == ["initialize", "cleanup"]
    assert report["targets"][0]["l2"]["reason"] == expected
    assert report["exit_code"] == (1 if hang or cleanup_fails else 0)
    assert "private-target-name" not in json.dumps(report)


@pytest.mark.parametrize("transport,wire", [("streamable-http", "http"), ("sse", "sse")])
def test_explicit_mcp_only_and_redaction(monkeypatch, capsys, tmp_path, transport, wire):
    _mock_http(monkeypatch, lambda request: httpx2.Response(200))
    calls = []

    async def probe(transports, url, headers):
        calls.append((transports, url, headers))
        return {"status": "ok", "tool_count": 2, "server_name": "server-secret"}

    monkeypatch.setattr(check_target, "probe_remote", probe)
    monkeypatch.setenv("MCP_TOKEN", "mcp-secret")
    config = _config(tmp_path,
        {"name": "network", "url": "https://example.test/chat",
         "mcp_proxy": {"upstream": {"transport": transport, "url": "https://example.test/mcp",
                                    "headers": {"Authorization": "Bearer ${MCP_TOKEN}"}}}},
        {"name": "local", "type": "cli", "command": [sys.executable],
         "mcp_proxy": {"upstream": {"transport": "stdio", "command": ["do-not-launch"]}}},
    )
    assert _cli(monkeypatch, capsys, "-c", config)["exit_code"] == 0
    assert calls == []
    report = _cli(monkeypatch, capsys, "-c", config, "--check-mcp")
    assert calls == [((wire,), "https://example.test/mcp", {"Authorization": "Bearer mcp-secret"})]
    assert report["targets"][0]["l3"]["tool_count"] == 2
    assert report["targets"][1]["l3"]["status"] == "skipped"
    assert report["exit_code"] == 0
    assert "secret" not in json.dumps(report)


@pytest.mark.parametrize(("status", "expected"), [
    (200, ("ok", "endpoint-responded")),
    (204, ("ok", "endpoint-responded")),
    (405, ("ok", "head-not-supported")),
    (501, ("failed", "unexpected-http-status")),
    (400, ("failed", "unexpected-http-status")),
    (404, ("failed", "unexpected-http-status")),
    (500, ("failed", "unexpected-http-status")),
    (307, ("failed", "unexpected-http-status")),
    (401, ("failed", "authentication-failed")),
    (403, ("failed", "authentication-failed")),
])
def test_http_head_probe_classifies_refusal_authentication_and_other_statuses(
    monkeypatch, capsys, status, expected,
):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        return httpx2.Response(status)

    _mock_http(monkeypatch, respond)
    report = _cli(monkeypatch, capsys, "--target", "https://example.test/chat")
    row = report["targets"][0]
    # Exactly one probe (HEAD); no follow-up GET/POST business request is sent.
    assert requests == [("HEAD", "/chat")]
    assert (row["l2"]["status"], row["l2"]["reason"]) == expected
    assert row["l2"]["http_status"] == status
    assert report["exit_code"] == (0 if expected[0] == "ok" else 1)


def test_http_get_health_check_still_treats_405_as_responded_and_501_as_unexpected(monkeypatch, capsys, tmp_path):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        return httpx2.Response(405 if request.url.path == "/ready" else 501)

    _mock_http(monkeypatch, respond)
    config = _config(tmp_path,
        {"type": "http", "name": "a", "url": "https://example.test/chat",
         "health_url": "https://example.test/ready"},
        {"type": "http", "name": "b", "url": "https://example.test/chat",
         "health_url": "https://example.test/missing"},
    )
    report = _cli(monkeypatch, capsys, "-c", config)
    assert requests == [("GET", "/ready"), ("GET", "/missing")]
    assert [row["l2"]["reason"] for row in report["targets"]] == ["endpoint-responded", "unexpected-http-status"]
    assert report["exit_code"] == 1


@pytest.mark.parametrize(("error", "reason"), [
    (httpx2.ConnectError("Connection refused"), "unreachable"),
    (httpx2.ReadError("Connection reset"), "unreachable"),
    (httpx2.ProxyError("Proxy refused"), "unreachable"),
    (httpx2.ReadTimeout("timed out"), "timeout"),
])
def test_http_head_probe_classifies_network_errors_and_timeouts(monkeypatch, capsys, error, reason):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        raise error

    _mock_http(monkeypatch, respond)
    report = _cli(monkeypatch, capsys, "--target", "https://example.test/chat")
    row = report["targets"][0]
    assert requests == [("HEAD", "/chat")]
    assert row["l2"]["status"] == "failed" and row["l2"]["reason"] == reason
    assert report["exit_code"] == 1


@pytest.mark.parametrize(("reason_phrase", "allow", "expected"), [
    (b"Unsupported method ('HEAD')", None, ("ok", "head-not-supported")),
    (b"Unsupported method ('HEAD')", "GET, POST", ("ok", "head-not-supported")),
    (b"Unsupported method ('HEAD')", "GET, HEAD", ("failed", "unexpected-http-status")),
    (b"Not Implemented", None, ("failed", "unexpected-http-status")),
    (b"Not Implemented", "POST", ("failed", "unexpected-http-status")),
])
def test_http_501_is_head_not_supported_only_when_the_response_points_at_head(
    monkeypatch, capsys, reason_phrase, allow, expected,
):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        headers = {"Allow": allow} if allow is not None else {}
        return httpx2.Response(501, headers=headers, extensions={"reason_phrase": reason_phrase})

    _mock_http(monkeypatch, respond)
    report = _cli(monkeypatch, capsys, "--target", "https://example.test/chat")
    row = report["targets"][0]
    assert requests == [("HEAD", "/chat")]
    assert (row["l2"]["status"], row["l2"]["reason"]) == expected
    assert row["l2"]["http_status"] == 501
    assert report["exit_code"] == (0 if expected[0] == "ok" else 1)


@pytest.mark.parametrize(("status", "reason_phrase", "expected"), [
    (405, None, ("ok", "head-not-supported")),
    (501, b"Unsupported method ('HEAD')", ("ok", "head-not-supported")),
    (501, b"Not Implemented", ("failed", "unexpected-http-status")),
])
def test_a2a_direct_rpc_url_keeps_the_precise_head_classification(
    monkeypatch, capsys, tmp_path, status, reason_phrase, expected,
):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        extensions = {"reason_phrase": reason_phrase} if reason_phrase is not None else {}
        return httpx2.Response(status, extensions=extensions)

    _mock_http(monkeypatch, respond)
    config = _config(tmp_path, {"type": "a2a", "name": "agent", "url": "https://example.test/rpc"})
    report = _cli(monkeypatch, capsys, "-c", config)
    assert requests == [("HEAD", "/rpc")]
    row = report["targets"][0]
    assert (row["l2"]["status"], row["l2"]["reason"], row["l2"]["http_status"]) == (*expected, status)
    assert report["exit_code"] == (0 if expected[0] == "ok" else 1)


@pytest.mark.parametrize(("status", "line"), [
    (200, "L2 ok: endpoint-responded (HTTP 200)"),
    (405, "L2 ok: head-not-supported (HTTP 405)"),
    (500, "L2 failed: unexpected-http-status (HTTP 500)"),
])
def test_human_output_shows_the_http_status_and_the_probe_scope(monkeypatch, capsys, status, line):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        return httpx2.Response(status)

    _mock_http(monkeypatch, respond)
    monkeypatch.setattr(sys, "argv", ["probebox", "check-target", "--target", "https://example.test/chat"])
    try:
        main()
    except SystemExit as error:
        code = error.code
    else:
        code = 0
    assert code == (0 if status in (200, 405) else 1)
    out = capsys.readouterr().out
    assert requests == [("HEAD", "/chat")]
    assert line in out
    assert "HTTP probe scope" in out
    assert "one HEAD request to the configured url" in out
    assert "the HTTP request/response business protocol is not verified" in out


@pytest.mark.parametrize(("head_status", "expected"), [
    (None, ("ok", "head-not-supported", 501)),
    (405, ("ok", "head-not-supported", 405)),
    (501, ("failed", "unexpected-http-status", 501)),
    (404, ("failed", "unexpected-http-status", 404)),
    (401, ("failed", "authentication-failed", 401)),
])
def test_toy_http_server_receives_only_the_head_probe(monkeypatch, capsys, head_status, expected):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    seen = []

    class ToyHandler(BaseHTTPRequestHandler):
        # Only GET is implemented; with no do_HEAD the base class answers HEAD with 501 by itself.
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_request(self, code="-", size="-"):
            seen.append((self.command, self.path, int(code)))

        def log_message(self, format, *args):
            pass

    if head_status is not None:
        def do_HEAD(self):
            self.send_response(head_status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        ToyHandler.do_HEAD = do_HEAD

    server = ThreadingHTTPServer(("127.0.0.1", 0), ToyHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        report = _cli(monkeypatch, capsys, "--target", f"http://127.0.0.1:{server.server_port}/chat")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    status, reason, http_status = expected
    assert seen == [("HEAD", "/chat", http_status)]
    row = report["targets"][0]
    assert (row["l2"]["status"], row["l2"]["reason"], row["l2"]["http_status"]) == (status, reason, http_status)
    assert report["exit_code"] == (0 if status == "ok" else 1)
