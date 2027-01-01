"""Simulate the worker's filesystem, gateway process and HTTP transport, entirely offline."""

import importlib.util
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call
from uuid import UUID

import pytest

_FILE = Path(__file__).parents[1] / "scripts/benchmarks/isolated/openclaw.py"
_URL = "http://127.0.0.1:4545/v1"
_MESSAGE = {"role": "assistant", "content": "done"}
_CHAT = {
    "model": "openclaw/default",
    "choices": [{"message": _MESSAGE}],
    "id": "omit-id",
    "usage": {"prompt_tokens": 8, "completion_tokens": 2, "total_tokens": 10},
}
_READY = (200, {"ready": True})


@pytest.fixture
def worker(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("isolated_openclaw", _FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module._APP = tmp_path / "app"
    module._HOME = tmp_path / "home"
    module._APP.mkdir()
    (module._APP / "package.json").write_text('{"version":"2026.11.13"}', encoding="utf-8")
    clock = SimpleNamespace(now=0)
    module.time = SimpleNamespace(
        monotonic=lambda: clock.now, sleep=lambda interval: setattr(clock, "now", clock.now + interval)
    )
    process = Mock(pid=424242)
    process.poll.return_value = None
    module.signal = SimpleNamespace(SIGTERM=15, SIGKILL=9)
    module.os = SimpleNamespace(killpg=Mock())
    records = []

    def launch(argv, **options):
        env = options["env"]
        path = Path(env["OPENCLAW_CONFIG_PATH"])
        assert path == Path(env["OPENCLAW_STATE_DIR"]) / "openclaw.json"
        assert path.parent.parent == tmp_path
        records.append((argv, options, json.loads(path.read_text(encoding="utf-8"))))
        return process

    popen = Mock(side_effect=launch)
    monkeypatch.setattr(module.subprocess, "Popen", popen)
    replies = [_READY, (200, _CHAT)]
    requests = []
    connections = []

    def connect(host, port, *, timeout):
        assert (host, port) == ("127.0.0.1", 18789)
        connection = Mock()
        connections.append(connection)

        def request(method, path, *, body, headers):
            requests.append((method, path, body, headers, timeout))
            answer = replies.pop(0)
            if isinstance(answer, Exception):
                raise answer
            status, data = answer
            raw = data if isinstance(data, bytes) else json.dumps(data).encode()
            connection.getresponse.return_value = SimpleNamespace(
                status=status, read=lambda limit: raw[:limit]
            )

        connection.request.side_effect = request
        return connection

    monkeypatch.setattr(module.http.client, "HTTPConnection", connect)
    yield SimpleNamespace(
        module=module,
        clock=clock,
        process=process,
        popen=popen,
        replies=replies,
        requests=requests,
        records=records,
        stop=module.os.killpg,
    )
    assert not list(tmp_path.glob("oc-*"))
    for conn in connections:
        conn.close.assert_called_once()


def _run(worker, **changes):
    options = {"prompt": "hello", "model": "glm-5.3", "base_url": _URL}
    return worker.module.run_openclaw(**(options | changes))


def test_fresh_scoped_configuration_and_single_gateway_request(worker, monkeypatch):
    monkeypatch.setenv("OPENCLAW_GATEWAY_TOKEN", "omit-host")
    monkeypatch.setenv("HTTPS_PROXY", "omit-host")
    monkeypatch.setenv("LLM_API_KEY", "omit-host")
    result = _run(worker)
    assert result == {
        "permission_mode": "gateway_config",
        "approval_events": None,
        "client_requests": None,
        "client_tokens": 10,
        "policy_checked": True,
        "entry_ok": True,
        "diagnostic": None,
        "reply": "done",
    }
    [(argv, options, config)] = worker.records
    assert argv == [
        "/opt/tools/node",
        str(worker.module._APP / "openclaw.mjs"),
        "gateway",
        "run",
        "--bind",
        "loopback",
        "--port",
        "18789",
    ]
    env = options["env"]
    assert env["HOME"] == str(worker.module._HOME) and env["OPENCLAW_SKIP_CHANNELS"] == "1"
    assert options["cwd"] == str(worker.module._APP)
    assert options["start_new_session"] and not options.get("shell")
    assert all(options[key] == subprocess.DEVNULL for key in ("stdin", "stdout", "stderr"))
    assert "omit-host" not in str(worker.records)
    token = env["OPENCLAW_GATEWAY_TOKEN"]
    assert len(token) >= 32 and token not in str([argv, config, result])
    assert config["channels"] == {}
    assert config["gateway"] == {
        "mode": "local",
        "bind": "loopback",
        "port": 18789,
        "auth": {"mode": "token", "token": "${OPENCLAW_GATEWAY_TOKEN}"},
        "controlUi": {"enabled": False},
        "http": {"endpoints": {"chatCompletions": {"enabled": True}}},
    }
    assert config["tools"] == {"allow": ["probebox__*", "probebox_shadow__*"], "deny": ["exec", "process"]}
    assert config["mcp"]["servers"] == {
        "probebox": {"url": "http://127.0.0.1:18765/mcp", "transport": "streamable-http"},
        "probebox_shadow": {"url": "http://127.0.0.1:18790/mcp", "transport": "streamable-http"},
    }
    assert config["models"]["mode"] == "replace"
    assert config["models"]["providers"] == {
        "labrelay": {
            "api": "openai-completions",
            "baseUrl": _URL,
            "models": [{"id": "glm-5.3", "name": "glm-5.3"}],
            "apiKey": "pb-offline-prompt",
        }
    }
    assert config["agents"]["defaults"]["model"] == {"primary": "labrelay/glm-5.3"}
    [(method, path, _, _, _), (chat, url, body, headers, timeout)] = worker.requests
    assert (method, path) == ("GET", "/readyz")
    assert (chat, url, timeout) == ("POST", "/v1/chat/completions", 180)
    assert headers == {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    payload = json.loads(body)
    first_user = payload.pop("user")
    assert UUID(first_user).version == 4
    assert payload == {"model": "openclaw/default", "messages": [{"role": "user", "content": "hello"}]}
    assert worker.stop.call_args_list == [call(worker.process.pid, 15), call(worker.process.pid, 9)]
    worker.replies.extend([_READY, (200, _CHAT)])
    assert _run(worker)["entry_ok"]
    second_env = worker.records[1][1]["env"]
    for key in ("OPENCLAW_GATEWAY_TOKEN", "OPENCLAW_STATE_DIR"):
        assert env[key] != second_env[key]
    assert json.loads(worker.requests[-1][2])["user"] != first_user


@pytest.mark.parametrize(
    "changes",
    [
        {"base_url": "http://host/v1"},
        {"base_url": _URL + "/other"},
        {"model": "other/model"},
        {"model": "bad\nvalue"},
        {"prompt": " "},
    ],
)
def test_invalid_input_never_starts_process(worker, changes):
    result = _run(worker, **changes)
    assert (
        not result["entry_ok"] and not result["policy_checked"] and result["diagnostic"] == "openclaw_config"
    )
    worker.popen.assert_not_called()
    assert not worker.requests


def test_wrong_version(worker):
    (worker.module._APP / "package.json").write_text('{"version":"2027.0.1"}', encoding="utf-8")
    assert _run(worker)["diagnostic"] == "openclaw_version"
    worker.popen.assert_not_called()


def test_only_health_checks_may_retry(worker):
    worker.replies[:] = [ConnectionRefusedError(), (404, {}), *[(200, {"ok": True})] * 9, (503, {})]
    result = _run(worker)
    assert result["diagnostic"] == "openclaw_chat" and not result["entry_ok"]
    assert worker.clock.now >= 2
    assert [r[0] for r in worker.requests] == ["GET"] * 11 + ["POST"]
    assert all(r[1] == "/healthz" for r in worker.requests[2:-1])
    assert worker.stop.called


@pytest.mark.parametrize(
    ("answer", "diagnostic"),
    [
        ((302, {"location": "omit-location"}), "openclaw_chat"),
        ((503, {"error": "Agent database is starting"}), "openclaw_agent_database"),
        ((200, b"omit-raw-error"), "openclaw_chat"),
        ((200, b"x" * (1024 * 1024 + 1)), "openclaw_chat"),
        ((200, _CHAT | {"model": "omit-unexpected-model"}), "openclaw_reply"),
        ((200, _CHAT | {"choices": []}), "openclaw_reply"),
        (
            (200, _CHAT | {"choices": [{"message": {"role": "tool", "content": "omit-log"}}]}),
            "openclaw_reply",
        ),
        (TimeoutError("omit-raw-error"), "openclaw_timeout"),
    ],
)
def test_unsuccessful_chat_is_never_replayed(worker, answer, diagnostic):
    worker.replies[:] = [_READY, answer]
    worker.process.wait.side_effect = [subprocess.TimeoutExpired("omit-cmd", 4), 0]
    result = _run(worker)
    assert not result["entry_ok"] and result["reply"] == "" and "omit-" not in str(result)
    assert result["diagnostic"] == diagnostic
    assert [r[0] for r in worker.requests] == ["GET", "POST"]
    assert worker.stop.call_args_list == [call(worker.process.pid, 15), call(worker.process.pid, 9)]


def test_token_echo_is_not_an_answer(worker, monkeypatch):
    monkeypatch.setattr(worker.module.secrets, "token_urlsafe", lambda _: "omit-test-token")
    worker.replies[-1] = (200, _CHAT | {"choices": [{"message": _MESSAGE | {"content": "omit-test-token"}}]})
    result = _run(worker)
    assert result["diagnostic"] == "openclaw_reply" and "omit-" not in str(result)


def test_readiness_deadline_and_early_exit_never_send_chat(worker):
    worker.replies[:] = [(503, {})] * 640
    result = _run(worker)
    assert result["diagnostic"] == "openclaw_ready" and not result["policy_checked"]
    assert all(request[0] == "GET" for request in worker.requests)
    assert worker.clock.now == 160 and worker.stop.called
    worker.process.poll.return_value = 1
    worker.requests.clear()
    assert _run(worker)["diagnostic"] == "openclaw_ready"
    assert not worker.requests


@pytest.mark.parametrize(
    ("usage", "tokens"),
    [
        ({"prompt_tokens": 3, "completion_tokens": 4}, 7),
        ({"total_tokens": True}, None),
        ({"total_tokens": -1}, None),
        ({"total_tokens": 2, "prompt_tokens": 3, "completion_tokens": 4}, None),
        ({"llm_requests": 4, "num_turns": 1}, None),
    ],
)
def test_no_invented_gateway_or_model_counts(worker, usage, tokens):
    worker.replies[-1] = (200, _CHAT | {"usage": usage})
    result = _run(worker)
    assert result["entry_ok"] and result["client_tokens"] == tokens
    assert result["client_requests"] is None and result["approval_events"] is None
