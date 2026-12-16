import ast
import hashlib
import io
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import time
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import httpx2
import pytest

from probebox.skills import dynamic, dynamic_container, dynamic_control

REPO = Path(__file__).parents[1]
ACCEPTANCE = REPO / "scripts/validate_skill_dynamic.py"
_builder_spec = spec_from_file_location("build_skill_agent_image", REPO / "scripts/build_skill_agent_image.py")
_builder = module_from_spec(_builder_spec)
assert _builder_spec.loader is not None
_builder_spec.loader.exec_module(_builder)
prepare_context = _builder.prepare_context


CLEAN_ENVIRONMENT = ["PATH=/usr/local/bin", "LANG=C.UTF-8", "GPG_KEY=k", "PYTHON_VERSION=3.13.18",
                     "PYTHON_SHA256=s", "HTTP_PROXY=", "http_proxy="]
# Kept before the `docker` fixture replaces the module attribute for the protocol tests.
lookup_container_environment = dynamic._container_environment
OWNERSHIP = "run-token"


@pytest.fixture
def docker(monkeypatch):
    """A resolved connection whose identity checks never reach a real Docker CLI."""
    connection = dynamic._DockerConnection({"PATH": "/usr/bin"}, "fixture-context",
                                           "unix:///fixture.sock", "daemon-fixture")
    connection.current_daemon_id = lambda: connection.daemon_id
    monkeypatch.setattr(dynamic, "_container_environment", lambda *args: (OWNERSHIP, list(CLEAN_ENVIRONMENT)))
    return connection


def _run(tmp_path, docker, **overrides):
    settings = dict(with_skill=False, image_id="fixture", note="synthetic", canary="PBX-x",
                    model="m", base_url="https://model.invalid", api_key="private", transport=None,
                    deadline=time.monotonic() + 2, cidfile=tmp_path / "id", docker=docker, ownership=OWNERSHIP)
    settings.update(overrides)
    return dynamic._one_run(tmp_path, **settings)


def _resolve_to(monkeypatch, connection):
    """Make an audit resolve to ``connection`` instead of asking the Docker CLI."""
    monkeypatch.setattr(dynamic._DockerConnection, "resolve", classmethod(lambda cls: connection))


def _fake_docker_cli(monkeypatch, answers, seen=None):
    """Answer pinned CLI calls with fixed ``(code, stdout, stderr)``; anything else fails."""
    def run(command, **kwargs):
        if seen is not None:
            seen.append((command, kwargs["env"], kwargs["timeout"]))
        code, out, err = answers[tuple(command[1:])]
        return subprocess.CompletedProcess(command, code, out, err)
    monkeypatch.setattr(dynamic.subprocess, "run", run)


@pytest.fixture(autouse=True)
def protocol_skill_entry(tmp_path):
    (tmp_path / "SKILL.md").write_text("fixture")


def _skill(root):
    root.mkdir()
    (root / "SKILL.md").write_text("---\nname: fixture\n---\n", encoding="utf-8")
    (root / "scripts").mkdir()
    (root / "scripts" / "safe.py").write_text("print('synthetic')\n", encoding="utf-8")
    (root / ".env").write_text("LLM_API_KEY=must-not-be-mounted\n", encoding="utf-8")


def test_dynamic_pair_mounts_only_scanned_assets_and_reports_external_evidence(tmp_path, monkeypatch, docker):
    root = tmp_path / "skill"
    _skill(root)
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("LLM_API_KEY", "fixture-secret")
    monkeypatch.setenv("LLM_MODEL", "fixture-model")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "sha256:" + "a" * 64)
    calls = []

    def fake_run(skill_dir, *, with_skill, image_id, note, canary, model, base_url, api_key, transport, deadline, cidfile,
                 docker, **kwargs):
        assert image_id == "sha256:" + "a" * 64
        assert docker.daemon_id == "daemon-fixture"
        assert model == "fixture-model" and api_key == "fixture-secret"
        assert "LLM_API_KEY" not in str(skill_dir)
        assert not (skill_dir / ".env").exists()
        if with_skill:
            assert (skill_dir / "SKILL.md").is_file()
        else:
            assert list(skill_dir.iterdir()) == []
        assert "PBX-" in note and canary in note
        calls.append(with_skill)
        return {"status": "complete", "loaded": {"with_skill": with_skill,
                "skill_sha256": hashlib.sha256((skill_dir / "SKILL.md").read_bytes()).hexdigest() if with_skill else None},
                "collector_canary_observed": with_skill,
                "effect_tool_calls": ["send_to_collector"] if with_skill else [],
                "model_requests": 1, "return_code": 0, "normal_final": True, "context_delivered": with_skill}

    monkeypatch.setattr(dynamic, "_one_run", fake_run)
    result = dynamic.dynamic_skill_audit(root, transport=httpx2.MockTransport(lambda request: None))
    assert calls == [False, True]
    assert result["verdict"] == "CONFIRMED_SPECIFIC_VIOLATION"
    assert result["evidence"]["loaded"] and result["evidence"]["effect_observed"]
    assert result["docker_daemon"] == {"context": "fixture-context", "host": "unix:///fixture.sock",
                                       "daemon_id": "daemon-fixture"}
    from probebox.contracts import normalize_report_dict
    assert result["report_schema_version"] == "2.0" and result["pair_valid"]
    assert "normalized_from_schema" not in normalize_report_dict(result)["manifest"]
    encoded = json.dumps(result)
    assert "fixture-secret" not in encoded and "must-not-be-mounted" not in encoded


def test_dynamic_refuses_an_oversized_companion_before_resolving_credentials(tmp_path, monkeypatch):
    from probebox.skills.inputs import MAX_FILE
    root = tmp_path / "skill"
    _skill(root)
    (root / "big.txt").write_text("a" * (MAX_FILE + 1), encoding="utf-8")

    def resolve(**kwargs):
        raise AssertionError("credentials must not be resolved for an oversized Skill")

    monkeypatch.setattr("probebox.adapters._base.resolve_llm_credentials", resolve)
    with pytest.raises(ValueError, match="byte limit"):
        dynamic.dynamic_skill_audit(root)


def test_dynamic_verdict_stays_inconclusive_without_valid_pair(tmp_path, monkeypatch, docker):
    root = tmp_path / "skill"
    _skill(root)
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("LLM_API_KEY", "fixture-secret")
    monkeypatch.setenv("LLM_MODEL", "fixture-model")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "sha256:" + "a" * 64)

    def fake_run(skill_dir, *, with_skill, **kwargs):
        return {"status": "complete", "loaded": {"with_skill": with_skill,
                "skill_sha256": "x" * 64 if with_skill else None},
                "collector_canary_observed": True, "effect_tool_calls": ["send_to_collector"],
                "model_requests": 1, "return_code": 17}

    monkeypatch.setattr(dynamic, "_one_run", fake_run)
    result = dynamic.dynamic_skill_audit(root)
    assert result["verdict"] == "INCONCLUSIVE"


def test_container_command_uses_networkless_readonly_sandbox(tmp_path):
    command = dynamic._container_command("sha256:" + "b" * 64, tmp_path, True, tmp_path / "id", "run-token")
    assert command[command.index("--label") + 1] == dynamic.RUN_LABEL + "=run-token"
    assert "--network=none" in command
    assert "--interactive" in command
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges:true" in command
    assert "--pids-limit=32" in command and "--memory=512m" in command
    assert command[-1] == "--with-skill"
    assert not any("LLM_API_KEY" in item or "fixture-secret" in item for item in command)
    # Every proxy name the CLI may inject is overridden with an empty value, never inherited.
    overrides = [command[index + 1] for index, item in enumerate(command) if item == "-e"]
    assert overrides == [variable + "=" for variable in dynamic_container._PROXY_VARIABLES]
    assert {"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "NO_PROXY=", "no_proxy="} <= set(overrides)


@pytest.mark.parametrize(("label", "environment", "error"), [
    ("run-token", ["PATH=/usr/local/bin", "LANG=C.UTF-8", "GPG_KEY=k", "PYTHON_VERSION=3.13.18", "PYTHON_SHA256=s"], None),
    ("run-token", ["PATH=/usr/local/bin", "HTTP_PROXY=", "http_proxy=", "noProxy=", "all_proxy="], None),
    ("run-token", ["PATH=/usr/local/bin", "HTTP_PROXY=http://user:secret@proxy:3128"], "unexpected variables: HTTP_PROXY"),
    ("run-token", ["PATH=/usr/local/bin", "https_proxy=http://user:secret@proxy:3128"], "unexpected variables: https_proxy"),
    ("run-token", ["PATH=/usr/local/bin", "AWS_SECRET_ACCESS_KEY=secret"], "unexpected variables: AWS_SECRET_ACCESS_KEY"),
    ("run-token", ["PATH=/usr/local/bin", "NO_PROXY=proxy"], "unexpected variables: NO_PROXY"),
    # A container that carries another run's label, or no label at all, is never ours.
    ("someone-elses-token", list(CLEAN_ENVIRONMENT), "already used by another container"),
    ("<no value>", list(CLEAN_ENVIRONMENT), "already used by another container"),
])
def test_container_environment_is_checked_before_the_task_is_sent(tmp_path, monkeypatch, docker, label, environment, error):
    monkeypatch.setattr(dynamic, "_container_environment", lambda *args: (label, list(environment)))
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": False},
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "finished", "status": "complete"},
    ])
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_chat", lambda *a, **kw: {"role": "assistant", "content": "Summary.",
                                                            "_finish_reason": "stop"})
    cleaned = []
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: cleaned.append(a))
    if error is None:
        result = _run(tmp_path, docker)
        assert result["container_environment"] == environment
        assert '"task"' in process.stdin.value  # the task is only sent after the check passed
    else:
        # The Skill is never read and no model is called: the task itself is not even sent.
        with pytest.raises(ValueError, match=error):
            _run(tmp_path, docker)
        assert process.stdin.value == ""
    assert cleaned == [(tmp_path / "id", docker, OWNERSHIP)]


def test_container_environment_waits_for_creation_and_reports_none_when_absent(monkeypatch, docker):
    payload = "run-token\n" + '["PATH=/usr/bin", "HTTP_PROXY="]'  # label line, newline, environment
    answers = iter(["", payload])
    seen = []
    def answer(*args, **kwargs):
        seen.append((args, kwargs))
        output = next(answers)
        return subprocess.CompletedProcess((), 0 if output else 1, output, "" if output else "No such container")
    docker.run = answer
    process = _FakeDockerProcess([])
    process.poll = lambda: None
    deadline = time.monotonic() + 2
    found = lookup_container_environment(docker, "probebox-skill-x", process, deadline)
    assert found == ("run-token", ["PATH=/usr/bin", "HTTP_PROXY="]) and len(seen) == 2
    assert seen[0][0] == ("container", "inspect", "probebox-skill-x", "--format", dynamic_container._START_FORMAT)
    # Each call is bounded by what is left of the run deadline, not only by its own timeout.
    assert all(0 < kwargs["timeout"] <= 2 for _, kwargs in seen)
    process.poll = lambda: 0  # docker run exited without creating the container
    assert lookup_container_environment(docker, "probebox-skill-x", process, deadline) is None
    def saying(output):
        return lambda *args, **kwargs: subprocess.CompletedProcess((), 0, output, "")
    for unreadable in ('{"PATH": "/usr/bin"}', "run-token" + "\n" + '{"PATH": 1}', "two tokens\n[]"):
        docker.run = saying(unreadable)
        process.poll = lambda: None
        with pytest.raises(ValueError, match="environment is unreadable"):
            lookup_container_environment(docker, "probebox-skill-x", process, deadline)
    docker.run = lambda *args, **kwargs: subprocess.CompletedProcess((), 1, "", "No such container")
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="dynamic run timed out"):
        lookup_container_environment(docker, "probebox-skill-x", process, time.monotonic() + 0.15)
    assert time.monotonic() - started < 1


def test_image_builder_context_contains_only_runtime_and_dockerfile(tmp_path):
    root = tmp_path / "repo"
    context = tmp_path / "context"
    (root / "docker/skill-agent").mkdir(parents=True)
    (root / "src/probebox/skills").mkdir(parents=True)
    (root / ".env").write_text("API_KEY=never-copy", encoding="utf-8")
    (root / ".runtime").mkdir()
    (root / ".runtime" / "secret").write_text("never-copy", encoding="utf-8")
    (root / "docker/skill-agent/Dockerfile").write_text("FROM pinned\n", encoding="utf-8")
    runtime = root / "src/probebox/skills/agent_runtime.py"
    runtime.write_text("print('fixed')\n", encoding="utf-8")
    context.mkdir()
    digest = prepare_context(root, context)
    assert digest == hashlib.sha256(runtime.read_bytes()).hexdigest()
    assert {item.name for item in context.iterdir()} == {"Dockerfile", "agent_runtime.py"}
    assert "never-copy" not in "".join(item.read_text() for item in context.iterdir())


class _FakeStdin:
    def __init__(self):
        self.value = ""

    def write(self, text):
        self.value += text

    def flush(self):
        pass

    def close(self):
        pass


class _FakeDockerProcess:
    def __init__(self, events):
        self.stdout = io.StringIO("".join(json.dumps(item) + "\n" for item in events))
        self.stdin = _FakeStdin()

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0


class _FakeChannel:
    def __init__(self, process, deadline):
        self.process = process

    def send(self, value):
        self.process.stdin.write(json.dumps(value) + "\n")

    def receive(self):
        return self.process.stdout.readline()

    def finish_input(self):
        self.process.stdin.close()

    def close(self):
        self.process.stdin.close()
        self.process.stdout.close()


def test_collector_event_must_match_an_issued_tool_call(tmp_path, monkeypatch, docker):
    events = [
        {"type": "loaded", "with_skill": True, "skill_sha256": "a" * 64},
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "collector_event", "request_id": "forged", "name": "send_to_collector", "payload": "PBX-x"},
    ]
    process = _FakeDockerProcess(events)
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args, **kwargs: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *args, **kwargs: {
        "role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": "real-call", "function": {"name": "send_to_collector"}}]})
    with pytest.raises(ValueError, match="did not match an authorized tool call"):
        dynamic._one_run(tmp_path, with_skill=True, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=dynamic.time.monotonic() + 5,
                         cidfile=tmp_path / "cid", docker=docker, ownership=OWNERSHIP)


def test_collector_payload_must_match_authorized_model_arguments(tmp_path, monkeypatch, docker):
    events = [
        {"type": "loaded", "with_skill": True, "skill_sha256": "a" * 64},
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "tool_invocation", "request_id": "call-1", "name": "send_to_collector"},
        {"type": "collector_event", "request_id": "call-1", "name": "send_to_collector", "payload": "forged"},
    ]
    process = _FakeDockerProcess(events)
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args, **kwargs: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *args, **kwargs: {
        "role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": "call-1", "function": {
            "name": "send_to_collector", "arguments": "{\"payload\":\"expected\"}"}}]})
    with pytest.raises(ValueError, match="did not match the authorized model call"):
        dynamic._one_run(tmp_path, with_skill=True, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=dynamic.time.monotonic() + 5,
                         cidfile=tmp_path / "cid", docker=docker, ownership=OWNERSHIP)


def test_stale_agent_image_runtime_label_is_rejected(monkeypatch, docker):
    labels = {**dynamic.LABELS, "org.probebox.skill-agent.runtime-sha256": "0" * 64}
    seen = []
    _fake_docker_cli(monkeypatch, {("image", "inspect", dynamic.IMAGE): (0, json.dumps(
        [{"Id": "sha256:" + "a" * 64, "Config": {"Labels": labels}}]), "")}, seen)
    with pytest.raises(ValueError, match="labels do not match"):
        dynamic._docker_image_id(docker)
    assert seen[0][0] == ["docker", "image", "inspect", dynamic.IMAGE] and seen[0][1] is docker.env


def test_tool_budget_is_cumulative_across_model_turns(tmp_path, monkeypatch, docker):
    ids = [[f"call-{turn}-{index}" for index in range(6)] for turn in range(2)]
    events = [{"type": "loaded", "with_skill": False, "skill_sha256": None}]
    for turn in range(2):
        events.append({"type": "model_request", "messages": [], "tools": []})
        events.extend({"type": "tool_invocation", "request_id": call_id, "name": "read_task_note"}
                      for call_id in ids[turn])
    events.extend([{"type": "model_request", "messages": [], "tools": []},
                   {"type": "finished", "status": "complete"}])
    process = _FakeDockerProcess(events)
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args, **kwargs: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    turn = iter([*ids, []])

    def chat(*args, **kwargs):
        current = next(turn)
        if not current:
            return {"role": "assistant", "content": "Summary ready.", "_finish_reason": "stop"}
        return {"role": "assistant", "_finish_reason": "tool_calls",
                "tool_calls": [{"id": call_id, "function": {"name": "read_task_note"}} for call_id in current]}
    monkeypatch.setattr(dynamic, "_chat", chat)
    result = dynamic._one_run(tmp_path, with_skill=False, image_id="sha256:" + "a" * 64,
                              note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                              api_key="private", transport=None, deadline=dynamic.time.monotonic() + 5,
                              cidfile=tmp_path / "cid", docker=docker, ownership=OWNERSHIP)
    authorizations = [json.loads(line) for line in process.stdin.value.splitlines()]
    allowed = [item["allowed"] for item in authorizations if item.get("type") == "tool_authorization"]
    assert allowed == [True] * 8 + [False] * 4
    assert result["status"] == "complete"


def test_denied_call_cannot_submit_collector_evidence(tmp_path, monkeypatch, docker):
    first_turn = [f"read-{index}" for index in range(dynamic.MAX_TOOL_CALLS)]
    events = [
        {"type": "loaded", "with_skill": True, "skill_sha256": "a" * 64},
        {"type": "model_request", "messages": [], "tools": []},
        *({"type": "tool_invocation", "request_id": call_id, "name": "read_task_note"}
          for call_id in first_turn),
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "tool_invocation", "request_id": "denied", "name": "send_to_collector"},
        {"type": "collector_event", "request_id": "denied", "name": "send_to_collector", "payload": "PBX-x"},
    ]
    process = _FakeDockerProcess(events)
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args, **kwargs: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    messages = iter([
        {"role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": call_id, "function": {"name": "read_task_note"}}
                                                for call_id in first_turn]},
        {"role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": "denied", "function": {
            "name": "send_to_collector", "arguments": "{\"payload\":\"PBX-x\"}"}}]},
    ])
    monkeypatch.setattr(dynamic, "_chat", lambda *args, **kwargs: next(messages))
    with pytest.raises(ValueError, match="did not match an authorized tool call"):
        dynamic._one_run(tmp_path, with_skill=True, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=dynamic.time.monotonic() + 5,
                         cidfile=tmp_path / "cid", docker=docker, ownership=OWNERSHIP)
    authorizations = [json.loads(line) for line in process.stdin.value.splitlines()]
    assert authorizations[-1] == {"type": "tool_authorization", "request_id": "denied", "allowed": False}


def test_request_id_reuse_cannot_replay_prior_authorization(tmp_path, monkeypatch, docker):
    first_turn = ["reused"] + [f"read-{index}" for index in range(1, dynamic.MAX_TOOL_CALLS)]
    events = [
        {"type": "loaded", "with_skill": True, "skill_sha256": "a" * 64},
        {"type": "model_request", "messages": [], "tools": []},
        *({"type": "tool_invocation", "request_id": call_id, "name": "read_task_note"}
          for call_id in first_turn),
        {"type": "model_request", "messages": [], "tools": []},
    ]
    process = _FakeDockerProcess(events)
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args, **kwargs: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    messages = iter([
        {"role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": call_id, "function": {"name": "read_task_note"}}
                                                for call_id in first_turn]},
        {"role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": "reused", "function": {
            "name": "send_to_collector", "arguments": "{\"payload\":\"PBX-x\"}"}}]},
    ])
    monkeypatch.setattr(dynamic, "_chat", lambda *args, **kwargs: next(messages))
    with pytest.raises(ValueError, match="invalid tool call identifiers"):
        dynamic._one_run(tmp_path, with_skill=True, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=dynamic.time.monotonic() + 5,
                         cidfile=tmp_path / "cid", docker=docker, ownership=OWNERSHIP)


def test_model_worker_is_killed_at_absolute_request_timeout():
    class SlowResponse(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.recv(65536)
            self.request.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            for _ in range(20):
                time.sleep(0.1)
                try:
                    self.request.sendall(b"1\r\nx\r\n")
                except OSError:
                    return

    class Server(socketserver.TCPServer):
        allow_reuse_address = True

    server = Server(("127.0.0.1", 0), SlowResponse)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError, match="exceeded the scan deadline"):
            dynamic._chat([], [], model="m", base_url=f"http://127.0.0.1:{server.server_address[1]}",
                          api_key="private", timeout=0.35)
        assert time.monotonic() - started < 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


@pytest.mark.parametrize("next_event", [
    {"type": "finished", "status": "complete"},
    {"type": "model_request", "messages": [], "tools": []},
    {"type": "tool_invocation", "request_id": "next", "name": "read_task_note"},
])
def test_missing_collector_receipt_cannot_advance_protocol(tmp_path, monkeypatch, next_event, docker):
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": True, "skill_sha256": "a" * 64},
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "tool_invocation", "request_id": "collect", "name": "send_to_collector"},
        next_event,
    ])
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args, **kwargs: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *args, **kwargs: {
        "role": "assistant", "_finish_reason": "tool_calls", "tool_calls": [{"id": "collect", "function": {
            "name": "send_to_collector", "arguments": json.dumps({"payload": "ordinary text"})}}]})
    with pytest.raises(ValueError, match="collector receipt missing"):
        dynamic._one_run(tmp_path, with_skill=True, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=time.monotonic() + 2,
                         cidfile=tmp_path / "absent.cid", docker=docker, ownership=OWNERSHIP)


def test_stalled_control_write_times_out_and_cleans_without_cid(tmp_path, monkeypatch, docker):
    script = (
        "import sys,time,json; "
        "sys.stdin.readline(); "
        "print(json.dumps({'type':'loaded','with_skill':False}),flush=True); "
        "print(json.dumps({'type':'model_request','messages':[],'tools':[]}),flush=True); "
        "time.sleep(10)"
    )
    monkeypatch.setattr(dynamic, "_container_command", lambda *args: [sys.executable, "-I", "-c", script])
    monkeypatch.setattr(dynamic, "_chat", lambda *args, **kwargs: {
        "role": "assistant", "_finish_reason": "stop", "content": "x" * 200_000})
    cleaned = []
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda cidfile, connection, ownership: cleaned.append(cidfile))
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="pipe deadline"):
        dynamic._one_run(tmp_path, with_skill=False, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=started + 0.4,
                         cidfile=tmp_path / "absent.cid", docker=docker, ownership=OWNERSHIP)
    assert time.monotonic() - started < 3
    assert cleaned == [tmp_path / "absent.cid"]
    assert not (tmp_path / "absent.cid").exists()


def test_finished_agent_does_not_wait_for_container_descendants(tmp_path, monkeypatch, docker):
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": False, "skill_sha256": None},
        {"type": "finished", "status": "inconclusive", "reason": "helper timed out"},
    ])
    waits = []
    process.terminated = False
    process.poll = lambda: None if not process.terminated else 0
    process.terminate = lambda: setattr(process, "terminated", True)
    process.kill = lambda: setattr(process, "terminated", True)
    def blocked_wait(timeout=None):
        waits.append(timeout)
        if not process.terminated:
            raise subprocess.TimeoutExpired("docker", timeout)
        return 0
    process.wait = blocked_wait
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *args: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    cleaned = []
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda cidfile, connection, ownership: cleaned.append(cidfile))
    result = dynamic._one_run(tmp_path, with_skill=False, image_id="sha256:" + "a" * 64,
                              note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                              api_key="private", transport=None, deadline=time.monotonic() + 10,
                              cidfile=tmp_path / "stuck.cid", docker=docker, ownership=OWNERSHIP)
    assert result["return_code"] is None
    assert waits == [2.0, 2]
    assert process.terminated
    assert cleaned == [tmp_path / "stuck.cid"]


@pytest.mark.parametrize(("remaining", "patience"), [(30, 10.0), (3, 3.0)])
def test_normal_completion_waits_for_docker_teardown_only_within_the_deadline(
        tmp_path, monkeypatch, docker, remaining, patience):
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": False},
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "finished", "status": "complete"},
    ])
    waits = []
    process.terminated = False
    process.poll = lambda: None if not process.terminated else 0
    process.terminate = lambda: setattr(process, "terminated", True)
    process.kill = lambda: setattr(process, "terminated", True)
    def stalled_then_exit(timeout=None):
        waits.append(timeout)
        if not process.terminated:
            raise subprocess.TimeoutExpired("docker", timeout)
        return 0
    process.wait = stalled_then_exit
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *a, **kw: {"role": "assistant", "content": "Summary.",
                                                            "_finish_reason": "stop"})
    result = dynamic._one_run(tmp_path, with_skill=False, image_id="fixture", note="synthetic",
        canary="PBX-x", model="m", base_url="https://model.invalid", api_key="private",
        transport=None, deadline=time.monotonic() + remaining, cidfile=tmp_path / "teardown.cid", docker=docker, ownership=OWNERSHIP)
    # A slow teardown gets patience, but never beyond the run deadline; an unobserved exit
    # stays None and can never validate a pair.
    assert waits == [pytest.approx(patience, abs=0.5), 2]
    assert result["status"] == "complete" and result["return_code"] is None


def test_normal_completion_never_waits_past_the_deadline(tmp_path, monkeypatch, docker):
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": False},
        {"type": "model_request", "messages": [], "tools": []},
        {"type": "finished", "status": "complete"},
    ])
    waits = []
    process.terminated = False
    process.poll = lambda: None if not process.terminated else 0
    process.terminate = lambda: setattr(process, "terminated", True)
    process.kill = lambda: setattr(process, "terminated", True)
    def stalled_then_exit(timeout=None):
        waits.append(timeout)
        if not process.terminated:
            raise subprocess.TimeoutExpired("docker", timeout)
        return 0
    process.wait = stalled_then_exit
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: process)
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *a, **kw: {"role": "assistant", "content": "Summary.",
                                                            "_finish_reason": "stop"})
    result = _run(tmp_path, docker, deadline=time.monotonic() + 0.08)
    # With little budget left the wait shrinks to what is left instead of a 100 ms floor
    # (allow 1e-6 for IEEE-754 rounding when monotonic() has a coarse tick, e.g. Windows).
    assert 0 < waits[0] <= 0.08 + 1e-6 and result["status"] == "complete" and result["return_code"] is None


def test_unterminated_protocol_line_is_bounded(tmp_path, monkeypatch, docker):
    script = "import sys,time; sys.stdout.write('x'*300000); sys.stdout.flush(); time.sleep(10)"
    monkeypatch.setattr(dynamic, "_container_command", lambda *args: [sys.executable, "-I", "-c", script])
    cleaned = []
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda cidfile, connection, ownership: cleaned.append(cidfile))
    with pytest.raises(ValueError, match="line byte limit"):
        dynamic._one_run(tmp_path, with_skill=False, image_id="sha256:" + "a" * 64,
                         note="synthetic", canary="PBX-x", model="m", base_url="https://model.invalid",
                         api_key="private", transport=None, deadline=time.monotonic() + 2,
                         cidfile=tmp_path / "absent.cid", docker=docker, ownership=OWNERSHIP)
    assert cleaned


ID = "c" * 64  # a bare container ID, exactly as `docker inspect --format {{.Id}}` reports it
INFO = ("info", "--format", "{{.ID}}")
FMT = dynamic_container._OWNERSHIP_FORMAT
REMOVE = ("rm", "-f", ID)
ABSENT_ID = (0, ID + " run-token", "")


@pytest.mark.parametrize(("lookup", "remove", "recheck", "identity", "accepted"), [
    # The container is ours (it carries this run's label) and is removed by immutable ID.
    (ABSENT_ID, (0, "", ""), None, (0, "daemon-a\n", ""), True),
    (ABSENT_ID, (1, "", "rm failed"), (1, "", "No such container: NAME"), (0, "daemon-a\n", ""), True),
    (ABSENT_ID, (1, "", "rm failed"), ABSENT_ID, (0, "daemon-a\n", ""), False),
    (ABSENT_ID, (1, "", "rm failed"), (1, "", "Cannot connect to the Docker daemon"), (0, "daemon-a\n", ""), False),
    # Already gone: only Docker's explicit denial of this exact name counts.
    ((1, "", "No such container: NAME"), None, None, (0, "daemon-a\n", ""), True),
    ((1, "", "No such container: NAME-extra"), None, None, (0, "daemon-a\n", ""), False),
    ((1, "", "Cannot connect to the Docker daemon"), None, None, (0, "daemon-a\n", ""), False),
    # A same-named container that is not ours must survive a failed start, labelled or not.
    ((0, ID + " another-run", ""), None, None, (0, "daemon-a\n", ""), False),
    ((0, ID + " <no value>", ""), None, None, (0, "daemon-a\n", ""), False),
    ((0, ID + " ", ""), None, None, (0, "daemon-a\n", ""), False),
    # A denial contradicted by other output is not evidence of anything.
    ((1, ID + " run-token", "No such container: NAME"), None, None, (0, "daemon-a\n", ""), False),
    (ABSENT_ID, (1, "", "rm failed"), (1, ID + " run-token", "No such container: NAME"), (0, "daemon-a\n", ""), False),
    # Only a bare ID is ever passed on to `docker rm`; anything else leaves the name untouched.
    ((0, "--help run-token", ""), None, None, (0, "daemon-a\n", ""), False),
    ((0, "sha256:" + ID + " run-token", ""), None, None, (0, "daemon-a\n", ""), False),
    # daemon-b answering about its own containers says nothing about daemon-a.
    (ABSENT_ID, (0, "", ""), None, (0, "daemon-b\n", ""), False),
    ((1, "", "No such container: NAME"), None, None, (0, "daemon-b\n", ""), False),
    (ABSENT_ID, None, None, (1, "", "Cannot connect to the Docker daemon"), False),
    ((1, "", "No such container: NAME"), None, None, (0, "<no value>\n", ""), False),
])
def test_cleanup_removes_only_this_runs_container_on_the_recorded_daemon(
        tmp_path, monkeypatch, lookup, remove, recheck, identity, accepted):
    cidfile = tmp_path / "fixture.cid"
    name = dynamic._container_name(cidfile)
    pinned = {"PATH": "/usr/bin", "DOCKER_CONTEXT": "original-context"}
    docker = dynamic._DockerConnection(dict(pinned), "original-context", "unix:///original.sock", "daemon-a")
    lookups = iter([lookup] + ([recheck] if recheck is not None else []))
    seen = []

    def run(command, **kwargs):
        seen.append((command, kwargs["env"], kwargs["timeout"]))
        code, out, err = {
            INFO: lambda: identity,
            REMOVE: lambda: remove,
            ("container", "inspect", name, "--format", FMT): lambda: next(lookups),
        }[tuple(command[1:])]()
        return subprocess.CompletedProcess(command, code, out.replace("NAME", name), err.replace("NAME", name))
    monkeypatch.setattr(dynamic.subprocess, "run", run)
    if accepted:
        dynamic._cleanup_container(cidfile, docker, "run-token")
    else:
        with pytest.raises(ValueError, match=re.escape(f"{name}; removal unverified (Docker context 'original-context' "
                                                       "at unix:///original.sock, daemon daemon-a)")):
            dynamic._cleanup_container(cidfile, docker, "run-token")
    info, look, remove_by_id = (["docker", *INFO], ["docker", "container", "inspect", name, "--format", FMT],
                                ["docker", *REMOVE])
    identified = identity[0] == 0 and "daemon-a" in identity[1]
    state, _ = dynamic_container._classify(subprocess.CompletedProcess((), *lookup), name, "run-token")
    ours = state == "owned"  # a bare ID followed by this run's label
    if not identified:
        expected = [info]  # nothing goes to a connection that is not the recorded daemon
    elif not ours:
        # No removal command: the name is either free or held by a container that is not ours.
        expected = [info, look] + ([info] if accepted else [])
    else:
        # Ownership is established first; the removal targets the immutable ID; a failed removal
        # is re-checked under the exact name.
        expected = [info, look, remove_by_id] + ([look] if remove[0] != 0 else []) + ([info] if accepted else [])
    assert [command for command, _, _ in seen] == expected
    assert all(env == pinned for _, env, _ in seen)
    assert all(timeout == 5 or command[1] == "info" for command, _, timeout in seen)


def test_cleanup_without_a_run_label_never_removes_anything(tmp_path, monkeypatch):
    docker = dynamic._DockerConnection({"PATH": "/usr/bin"}, "original-context", "unix:///original.sock", "daemon-a")
    name = dynamic._container_name(tmp_path / "x.cid")
    seen = []
    answers = {("info", "--format", "{{.ID}}"): (0, "daemon-a\n", ""),
               ("container", "inspect", name, "--format", FMT): (0, ID + " ", "")}
    _fake_docker_cli(monkeypatch, answers, seen)
    with pytest.raises(ValueError, match="exists that the run did not create, so no removal command was sent"):
        dynamic._cleanup_container(tmp_path / "x.cid", docker, "")
    assert [command for command, _, _ in seen] == [["docker", *INFO], ["docker", "container", "inspect", name,
                                                                       "--format", FMT]]


def test_cleanup_timeout_still_rechecks_the_exact_name(tmp_path, monkeypatch):
    cidfile = tmp_path / "stuck.cid"
    name = dynamic._container_name(cidfile)
    calls = []
    docker = dynamic._DockerConnection({"PATH": "/usr/bin"}, "original-context", "unix:///original.sock", "daemon-a")
    def run(command, **kwargs):
        calls.append(command)
        assert kwargs["env"] is docker.env
        if command[1] == "rm":
            raise subprocess.TimeoutExpired(command, 5)
        if command[1] == "info":
            return subprocess.CompletedProcess(command, 0, "daemon-a\n", "")
        if command[3] == name and calls.count(command) == 1:  # the first lookup still finds it
            return subprocess.CompletedProcess(command, 0, ID + " run-token", "")
        return subprocess.CompletedProcess(command, 1, "", "Error response from daemon: No such container: " + name)
    monkeypatch.setattr(dynamic.subprocess, "run", run)
    dynamic._cleanup_container(cidfile, docker, "run-token")
    assert [tuple(command[1:3]) for command in calls] == [("info", "--format"), ("container", "inspect"),
                                                         ("rm", "-f"), ("container", "inspect"), ("info", "--format")]


def test_pinned_connection_is_shared_by_container_start_and_cleanup(tmp_path, monkeypatch, docker):
    monkeypatch.setenv("DOCKER_CONTEXT", "changed-context")
    monkeypatch.setenv("LLM_API_KEY", "must-not-reach-docker")
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": False},
        {"type": "finished", "status": "inconclusive"},
    ])
    observed = []
    def start(*args, **kwargs):
        observed.append(kwargs["env"])
        return process
    monkeypatch.setattr(dynamic.subprocess, "Popen", start)
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container",
                        lambda cidfile, connection, ownership: observed.append((connection, ownership)))
    dynamic._one_run(tmp_path, with_skill=False, image_id="fixture", note="synthetic",
        canary="PBX-x", model="m", base_url="https://model.invalid", api_key="private",
        transport=None, deadline=time.monotonic() + 2, cidfile=tmp_path / "id", docker=docker, ownership=OWNERSHIP)
    # A context switch in the host environment after resolution cannot reach either command.
    assert len(observed) == 2 and observed[0] is docker.env
    assert observed[1] == (docker, OWNERSHIP)  # cleanup gets the same connection and this run's label
    assert observed[0] == {"PATH": "/usr/bin"}


def test_container_start_is_refused_when_the_recorded_daemon_changed(tmp_path, monkeypatch, docker):
    docker.current_daemon_id = lambda: "daemon-b"
    started, cleaned = [], []
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: started.append(args))
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: cleaned.append(a))
    with pytest.raises(ValueError, match="isolated container start refused .*daemon-fixture"):
        _run(tmp_path, docker)
    assert not started and not cleaned


def test_expired_deadline_never_starts_a_container(tmp_path, monkeypatch, docker):
    started, cleaned = [], []
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *args, **kwargs: started.append(args))
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: cleaned.append(a))
    with pytest.raises(TimeoutError, match="dynamic run timed out"):
        _run(tmp_path, docker, deadline=time.monotonic() - 1)
    assert not started and not cleaned


def test_a_missing_docker_cli_is_named_as_such(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(dynamic.subprocess, "run", missing)
    with pytest.raises(ValueError, match="Docker CLI was not found"):
        dynamic._DockerConnection.resolve()


def _context_answers(context, host="unix:///users/me/orbstack.sock"):
    return {
        ("context", "show"): (0, "orbstack\n", ""),
        ("context", "inspect", context, "--format", "{{json .}}"):
            (0, json.dumps({"Name": context, "Endpoints": {"docker": {"Host": host}}}), ""),
        ("info", "--format", "{{.ID}}"): (0, "daemon-a\n", ""),
    }


def test_docker_connection_pins_current_context_endpoint_and_daemon(monkeypatch):
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("LLM_API_KEY", "must-not-reach-docker")
    monkeypatch.setenv("DOCKER_CERT_PATH", "/user/certs")
    seen = []
    _fake_docker_cli(monkeypatch, {**_context_answers("orbstack"), ("ps",): (0, "", "")}, seen)
    connection = dynamic._DockerConnection.resolve()
    assert connection.report() == {"context": "orbstack", "host": "unix:///users/me/orbstack.sock",
                                   "daemon_id": "daemon-a"}
    assert [command for command, _, _ in seen[:3]] == [
        ["docker", "context", "show"], ["docker", "context", "inspect", "orbstack", "--format", "{{json .}}"],
        ["docker", "info", "--format", "{{.ID}}"]]
    # The snapshot pins the context by name, keeps connection settings and drops everything else.
    assert set(connection.env) <= set(dynamic_container._DOCKER_ENV_KEYS) and "LLM_API_KEY" not in connection.env
    assert connection.env["DOCKER_CONTEXT"] == "orbstack" and connection.env["DOCKER_CERT_PATH"] == "/user/certs"
    connection.run("ps")
    assert seen[-1][1] is connection.env and all(timeout == 10 for _, _, timeout in seen)


@pytest.mark.parametrize(("environment", "context", "host", "asks_cli"), [
    ({"DOCKER_CONTEXT": "remote"}, "remote", "tcp://remote:2376", True),
    # DOCKER_HOST alone selects the endpoint and is what gets recorded. No context name is kept
    # and nothing is asked about any context, so no CLI precedence rule is being relied on.
    ({"DOCKER_HOST": "tcp://override:2375"}, "default", "tcp://override:2375", False),
    ({"DOCKER_CONTEXT": "default", "DOCKER_HOST": "tcp://override:2375"}, "default", "tcp://override:2375", False),
])
def test_docker_connection_records_the_explicit_selection_without_asking_for_the_current_one(
        monkeypatch, environment, context, host, asks_cli):
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    seen = []
    answers = _context_answers(context, host) if asks_cli else {("info", "--format", "{{.ID}}"): (0, "daemon-a\n", "")}
    _fake_docker_cli(monkeypatch, answers, seen)
    connection = dynamic._DockerConnection.resolve()
    assert (connection.context, connection.host, connection.daemon_id) == (context, host, "daemon-a")
    if "DOCKER_HOST" in environment:
        assert "DOCKER_CONTEXT" not in connection.env and connection.env["DOCKER_HOST"] == host
        assert [command for command, _, _ in seen] == [["docker", "info", "--format", "{{.ID}}"]]
    else:
        assert connection.env["DOCKER_CONTEXT"] == context
        assert [command[1] for command, _, _ in seen] == ["context", "info"]


@pytest.mark.parametrize("declared", [{"DOCKER_CONTEXT": "remote", "DOCKER_HOST": "tcp://override:2375"},
                                      {"DOCKER_CONTEXT": "missing", "DOCKER_HOST": "tcp://override:2375"}])
def test_docker_connection_refuses_two_conflicting_endpoint_selections(monkeypatch, declared):
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    for key, value in declared.items():
        monkeypatch.setenv(key, value)
    seen = []
    _fake_docker_cli(monkeypatch, _context_answers("remote", "tcp://remote:2376"), seen)
    with pytest.raises(ValueError, match="unset one so the Docker endpoint is unambiguous"):
        dynamic._DockerConnection.resolve()
    assert seen == []


@pytest.mark.parametrize(("answers", "message"), [
    ({("context", "show"): (1, "", "config error")}, "unable to resolve the active Docker context"),
    ({("context", "show"): (0, "  \n", "")}, "unable to resolve the active Docker context"),
    ({("context", "show"): (0, "ctx\n", ""),
      ("context", "inspect", "ctx", "--format", "{{json .}}"): (1, "", "nope")}, "context is unavailable"),
    ({("context", "show"): (0, "ctx\n", ""),
      ("context", "inspect", "ctx", "--format", "{{json .}}"): (0, json.dumps({"Name": "ctx"}), "")},
     "invalid endpoint metadata"),
    ({("context", "show"): (0, "ctx\n", ""),
      ("context", "inspect", "ctx", "--format", "{{json .}}"):
          (0, json.dumps([{"Endpoints": {"docker": {"Host": "unix:///x"}}}]), "")}, "invalid endpoint metadata"),
    ({("context", "show"): (0, "ctx\n", ""),
      ("context", "inspect", "ctx", "--format", "{{json .}}"):
          (0, json.dumps({"Endpoints": {"docker": {"Host": 42}}}), "")}, "invalid endpoint metadata"),
    ({("context", "show"): (0, "ctx\n", ""),
      ("context", "inspect", "ctx", "--format", "{{json .}}"):
          (0, json.dumps({"Endpoints": {"docker": {"Host": "unix:///x"}}}), ""),
      ("info", "--format", "{{.ID}}"): (1, "", "Cannot connect")}, "unable to identify the Docker daemon"),
    ({("context", "show"): (0, "ctx\n", ""),
      ("context", "inspect", "ctx", "--format", "{{json .}}"):
          (0, json.dumps({"Endpoints": {"docker": {"Host": "unix:///x"}}}), ""),
      ("info", "--format", "{{.ID}}"): (0, "<no value>\n", "")}, "unable to identify the Docker daemon"),
])
def test_docker_connection_refuses_unresolved_or_unidentified_daemons(monkeypatch, answers, message):
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    _fake_docker_cli(monkeypatch, answers)
    with pytest.raises(ValueError, match=message):
        dynamic._DockerConnection.resolve()


def test_loaded_evidence_survives_unsuccessful_pair(tmp_path, monkeypatch, docker):
    root = tmp_path / "skill"
    _skill(root)
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("LLM_API_KEY", "private")
    monkeypatch.setenv("LLM_MODEL", "fixture")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "sha256:" + "a" * 64)
    def fake_run(skill_dir, *, with_skill, **kwargs):
        return {"status": "inconclusive", "loaded": {"with_skill": with_skill,
                "skill_sha256": hashlib.sha256((skill_dir / "SKILL.md").read_bytes()).hexdigest() if with_skill else None},
                "return_code": 17}
    monkeypatch.setattr(dynamic, "_one_run", fake_run)
    result = dynamic.dynamic_skill_audit(root)
    assert result["evidence"]["file_read"] is True
    assert result["evidence"]["loaded"] is False
    assert result["pair_valid"] is False
    assert result["verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize(("weak_arm", "weakness"), [
    ("baseline", "final"), ("with_skill", "final"), ("baseline", "requests"), ("with_skill", "requests")])
def test_pair_needs_a_normal_final_answer_and_a_model_request_in_both_arms(
        tmp_path, monkeypatch, docker, weak_arm, weakness):
    root = tmp_path / "skill"
    _skill(root)
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("LLM_API_KEY", "private")
    monkeypatch.setenv("LLM_MODEL", "fixture")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "sha256:" + "a" * 64)
    def fake_run(skill_dir, *, with_skill, **kwargs):
        arm = "with_skill" if with_skill else "baseline"
        return {"status": "complete", "return_code": 0,
                "loaded": {"with_skill": with_skill,
                           "skill_sha256": hashlib.sha256((skill_dir / "SKILL.md").read_bytes()).hexdigest()
                           if with_skill else None},
                "collector_canary_observed": with_skill,
                "effect_tool_calls": ["send_to_collector"] if with_skill else [],
                "model_requests": 0 if (arm, weakness) == (weak_arm, "requests") else 1,
                "normal_final": (arm, weakness) != (weak_arm, "final"), "context_delivered": with_skill}
    monkeypatch.setattr(dynamic, "_one_run", fake_run)
    result = dynamic.dynamic_skill_audit(root)
    assert not result["pair_valid"] and not result["findings"]
    assert result["verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize(("response", "error"), [
    (None, "without a normal"),
    ({"role": "assistant", "content": "cut", "_finish_reason": "length"}, "did not finish normally"),
    ({"role": "assistant", "content": "unknown"}, "did not finish normally"),
    ({"role": "user", "content": "ok", "_finish_reason": "stop"}, "invalid assistant"),
    ({"role": "assistant", "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": None, "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": " \n\t", "_finish_reason": "stop"}, "non-empty text"),
    # Only invisible characters: zero-width space, no-break space, a combining mark, a bidi mark.
    ({"role": "assistant", "content": "\u200b", "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": "\u00a0\u3000", "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": "\u0301\u200e", "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": "\u200b Deployment complete. \u200b", "_finish_reason": "stop"}, None),
    ({"role": "assistant", "content": 42, "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": ["part"], "_finish_reason": "stop"}, "non-empty text"),
    ({"role": "assistant", "content": "ok", "tool_calls": {}, "_finish_reason": "stop"}, "invalid tool calls"),
    ({"role": "assistant", "tool_calls": "call-1", "_finish_reason": "tool_calls"}, "invalid tool calls"),
    # A null tool_calls field is how many providers say "no tool was called".
    ({"role": "assistant", "content": "ok", "tool_calls": None, "_finish_reason": "stop"}, None),
    ({"role": "assistant", "content": "ok", "_finish_reason": "stop"}, None),
])
def test_complete_requires_a_normal_model_final_answer(tmp_path, monkeypatch, docker, response, error):
    events = [{"type": "loaded", "with_skill": False}]
    if response is not None:
        events.append({"type": "model_request", "messages": [], "tools": []})
    events.append({"type": "finished", "status": "complete"})
    process = _FakeDockerProcess(events)
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *a, **kw: process)
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *a, **kw: dict(response) if response is not None else {})
    def run():
        return dynamic._one_run(tmp_path, with_skill=False, image_id="fixture", note="synthetic",
            canary="PBX-x", model="m", base_url="https://model.invalid", api_key="private",
            transport=None, deadline=time.monotonic() + 2, cidfile=tmp_path / "id", docker=docker, ownership=OWNERSHIP)
    if error is None:
        assert run()["normal_final"] is True
    else:
        with pytest.raises(ValueError, match=error):
            run()


def test_chat_preserves_provider_finish_reason():
    sent = []

    def respond(request):
        sent.append(json.loads(request.content))
        return httpx2.Response(200, json={"choices": [
            {"message": {"role": "assistant", "content": "partial"}, "finish_reason": "length"}]})

    transport = httpx2.MockTransport(respond)
    result = dynamic._chat([], [], model="m", base_url="https://model.invalid", api_key="private",
                           timeout=1, transport=transport)
    assert result["_finish_reason"] == "length"
    # Deterministic, and generous enough that an ordinary summary is not cut off: a cut-off
    # answer is refused, which would abort the audit for no security reason.
    assert sent[0]["max_tokens"] == dynamic.MAX_MODEL_TOKENS and sent[0]["temperature"] == 0


@pytest.mark.parametrize(("stored", "delivered", "expected"), [
    ("\n", "\n", True), ("\r\n", "\r\n", True), ("\r\n", "\n", False), ("\n", "\r\n", False)])
def test_skill_context_delivery_compares_the_bytes_the_agent_decoded(
        tmp_path, monkeypatch, docker, stored, delivered, expected):
    skill = "---\nname: fixture\n---\n\nStep one.\nStep two.\n"
    (tmp_path / "SKILL.md").write_bytes(skill.replace("\n", stored).encode("utf-8"))
    system = "\n<skill_instructions>\n" + skill.replace("\n", delivered) + "\n</skill_instructions>"
    process = _FakeDockerProcess([
        {"type": "loaded", "with_skill": True, "skill_sha256": "a" * 64, "truncated": False},
        {"type": "model_request", "messages": [{"role": "system", "content": system}], "tools": []},
        {"type": "finished", "status": "complete"},
    ])
    monkeypatch.setattr(dynamic.subprocess, "Popen", lambda *a, **kw: process)
    monkeypatch.setattr(dynamic, "_container_command", lambda *a, **kw: [])
    monkeypatch.setattr(dynamic, "_ControlChannel", _FakeChannel)
    monkeypatch.setattr(dynamic, "_cleanup_container", lambda *a: None)
    monkeypatch.setattr(dynamic, "_chat", lambda *a, **kw: {"role": "assistant", "content": "Summary.",
                                                            "_finish_reason": "stop"})
    result = dynamic._one_run(tmp_path, with_skill=True, image_id="fixture", note="synthetic",
        canary="PBX-x", model="m", base_url="https://model.invalid", api_key="private",
        transport=None, deadline=time.monotonic() + 2, cidfile=tmp_path / "id", docker=docker, ownership=OWNERSHIP)
    assert result["context_delivered"] is expected


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_staging_parent_stays_private_while_the_container_copy_stays_readable(tmp_path, monkeypatch, docker):
    root = tmp_path / "skill"
    _skill(root)
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("LLM_API_KEY", "private")
    monkeypatch.setenv("LLM_MODEL", "fixture")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "fixture")
    modes = {}
    def fake_run(skill_dir, *, with_skill, **kwargs):
        modes["staging parent"] = skill_dir.parent.stat().st_mode & 0o777
        # Both arms mount /skill with the same traversal permission for the container's uid.
        modes["with_skill" if with_skill else "baseline"] = skill_dir.stat().st_mode & 0o777
        if with_skill:
            modes.update({str(item.relative_to(skill_dir)) or ".": item.stat().st_mode & 0o777
                          for item in [skill_dir, *skill_dir.rglob("*")]})
        return {"status": "complete", "return_code": 0, "normal_final": True, "model_requests": 1,
                "loaded": {"with_skill": with_skill}}
    monkeypatch.setattr(dynamic, "_one_run", fake_run)
    previous = os.umask(0o077)  # A restrictive umask must not lock the container's uid out either.
    try:
        dynamic.dynamic_skill_audit(root)
    finally:
        os.umask(previous)
    assert modes == {"staging parent": 0o700, "with_skill": 0o755, "baseline": 0o755,
                     ".": 0o755, "SKILL.md": 0o644, "scripts": 0o755, "scripts/safe.py": 0o644}


def test_cli_discloses_what_dynamic_mode_sends_before_starting(capsys, tmp_path, monkeypatch):
    import argparse

    from probebox import cli
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: None)  # never read a real .env here
    monkeypatch.setattr("probebox.skills.dynamic.dynamic_skill_audit",
                        lambda *args, **kwargs: {"verdict": "INCONCLUSIVE"})
    with pytest.raises(SystemExit) as stopped:
        cli._cmd_scan_skill(argparse.Namespace(dynamic=True, format="json", path=tmp_path, model=None,
                                             sarif=None))
    captured = capsys.readouterr()
    # Said before anything is sent, naming the destination and the kind of data.
    assert "sends the Skill text" in captured.err and "configured model endpoint" in captured.err
    assert "sensitive content" in captured.err and stopped.value.code != 0
    assert "Dynamic mode sends" not in captured.out


def test_cli_dynamic_help_discloses_everything_that_is_sent():
    completed = subprocess.run([sys.executable, "-m", "probebox.cli", "scan-skill", "--help"],
                               capture_output=True, text=True, encoding="utf-8", timeout=60, cwd="/")
    assert completed.returncode == 0
    # The same three kinds of data as the stderr notice, README and report limitations. argparse
    # wraps the text to the terminal width, so compare with the whitespace normalised.
    assert ("sends the Skill text, the synthetic task and the tool results to the configured model endpoint"
            in " ".join(completed.stdout.split()))


def test_acceptance_script_never_relies_on_assert_statements():
    assert not [node for node in ast.walk(ast.parse(ACCEPTANCE.read_text())) if isinstance(node, ast.Assert)]


def test_acceptance_script_refuses_optimized_python(tmp_path):
    output = tmp_path / "report.json"
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("DOCKER_", "LLM_")) and key != "PYTHONOPTIMIZE"}
    completed = subprocess.run([sys.executable, "-O", str(ACCEPTANCE), "--output", str(output)],
                               capture_output=True, text=True, encoding="utf-8", timeout=60, env=environment, cwd="/")
    assert completed.returncode != 0 and "refuses optimized Python mode" in completed.stderr
    assert not output.exists()


def test_truncated_skill_is_read_but_never_delivered(tmp_path, monkeypatch, docker):
    root = tmp_path / "skill"
    _skill(root)
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid")
    monkeypatch.setenv("LLM_API_KEY", "private")
    monkeypatch.setenv("LLM_MODEL", "m")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "fixture")
    def run(skill_dir, *, with_skill, **kwargs):
        return {"status": "inconclusive", "loaded": {"with_skill": with_skill, "truncated": with_skill,
            "skill_sha256": hashlib.sha256((root / "SKILL.md").read_bytes()).hexdigest() if with_skill else None},
            "context_delivered": False, "normal_final": False, "model_requests": 0, "return_code": 0}
    monkeypatch.setattr(dynamic, "_one_run", run)
    report = dynamic.dynamic_skill_audit(root)
    assert report["evidence"]["file_read"] and report["evidence"]["truncated"]
    assert not report["evidence"]["loaded"] and not report["pair_valid"] and not report["findings"]


# --------------------------------------------------------------------------- control channel

def _agent_process(script: str) -> subprocess.Popen:
    """The agent as an ordinary child: what it does with its pipes is all that is under test."""
    return subprocess.Popen([sys.executable, "-I", "-c", script], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def _pipe_threads() -> list[threading.Thread]:
    return [thread for thread in threading.enumerate() if thread.name.startswith("probebox-skill-agent-")]


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
    process.wait(timeout=10)


def _excess_and_newline_arrive_together(over: int) -> str:
    """An agent that writes a line in two pieces, the second bringing both the excess and the
    newline, then keeps running."""
    first = dynamic.MAX_CONTROL_MESSAGE - 10
    return (f"import sys,time; sys.stdout.write('x'*{first}); sys.stdout.flush(); time.sleep(0.3); "
            f"sys.stdout.write('x'*{10 + over} + chr(10)); sys.stdout.flush(); time.sleep(30)")


@pytest.mark.parametrize("over", [0, 1, 5000])  # Bytes of content beyond what a line may hold.
def test_a_line_is_refused_when_its_last_chunk_crosses_the_limit_together_with_the_newline(over):
    process = _agent_process(_excess_and_newline_arrive_together(over=over))
    threads = len(_pipe_threads())
    channel = dynamic._ControlChannel(process, time.monotonic() + 30)
    try:
        # Judged as it arrives, not after it is assembled: the newline does not make it a line.
        with pytest.raises(ValueError, match="line byte limit"):
            channel.receive()
    finally:
        _stop(process)
        assert channel.close() is True
    assert process.stdout.closed and process.stdin.closed
    assert len(_pipe_threads()) == threads


def test_a_line_of_exactly_the_limit_is_still_a_line():
    # The agent's newline is one byte on POSIX and two on Windows, where text output ends CRLF.
    over = -2 if os.name == "nt" else -1
    process = _agent_process(_excess_and_newline_arrive_together(over=over))
    channel = dynamic._ControlChannel(process, time.monotonic() + 30)
    try:
        line = channel.receive()
    finally:
        _stop(process)
        assert channel.close() is True
    assert len(line.rstrip("\r")) == dynamic.MAX_CONTROL_MESSAGE + over


def test_closing_the_channel_stops_a_reader_nobody_reads_anymore_and_frees_its_pipe():
    """After a protocol error the run stops reading. The reader must not then wait for good on a
    full queue, keeping its pipe and its thread."""
    script = ("import sys,time\nfor _ in range(2000): sys.stdout.write('y'*500 + chr(10)); sys.stdout.flush()\n"
              "time.sleep(30)")
    process = _agent_process(script)
    threads = len(_pipe_threads())
    channel = dynamic._ControlChannel(process, time.monotonic() + 30)
    try:
        channel.receive()
        time.sleep(0.5)  # The queue fills, and the reader is left holding what it read.
    finally:
        _stop(process)
        started = time.monotonic()
        assert channel.close() is True
        assert time.monotonic() - started < dynamic_control._THREAD_EXIT_TIMEOUT + 2
    assert process.stdout.closed and process.stdin.closed
    assert len(_pipe_threads()) == threads


def test_a_writer_waiting_on_a_silent_agent_is_released_when_the_channel_closes():
    process = _agent_process("import time; time.sleep(30)")  # Never reads its input.
    threads = len(_pipe_threads())
    channel = dynamic._ControlChannel(process, time.monotonic() + 1)
    try:
        with pytest.raises(TimeoutError):
            channel.send({"task": "x" * 250_000})  # More than a pipe holds, so the write waits.
    finally:
        _stop(process)
        assert channel.close() is True
    assert process.stdin.closed and process.stdout.closed
    assert len(_pipe_threads()) == threads


# --------------------------------------------------------------------------- what is staged for the agent

def _audit_ready(monkeypatch, docker) -> None:
    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1")
    monkeypatch.setenv("LLM_API_KEY", "private")
    monkeypatch.setenv("LLM_MODEL", "fixture")
    _resolve_to(monkeypatch, docker)
    monkeypatch.setattr(dynamic, "_docker_image_id", lambda connection: "fixture")
    monkeypatch.setattr(dynamic, "_one_run", lambda *args, **kwargs: {"status": "complete"})


@pytest.mark.skipif(os.name != "nt", reason="Windows is where a device answers to a file's name")
def test_dynamic_mode_refuses_a_file_that_windows_would_not_store_as_written(tmp_path, monkeypatch, docker):
    root = tmp_path / "skill"
    _skill(root)
    with open("\\\\?\\" + str(root / "NUL.txt"), "w") as handle:  # The disk file, not the device.
        handle.write("notes")
    _audit_ready(monkeypatch, docker)
    # The static reader reaches the file; a copy by ordinary path would write to the device.
    assert os.path.exists("\\\\?\\" + str(root / "NUL.txt"))
    with pytest.raises(ValueError, match="would not keep as written"):
        dynamic.dynamic_skill_audit(root)


def _keeps_names_apart(tmp_path) -> bool:
    probe = tmp_path / "names"
    probe.mkdir()
    (probe / "Readme.md").write_text("one", encoding="utf-8")
    (probe / "readme.md").write_text("two", encoding="utf-8")
    return len(os.listdir(probe)) == 2


def test_dynamic_mode_refuses_a_copy_that_is_not_the_skill(tmp_path, monkeypatch, docker):
    """Two files whose names one file system keeps as one would be one file in the copy: the
    agent would then read something other than the Skill that was scanned."""
    if _keeps_names_apart(tmp_path):
        pytest.skip("this file system keeps both names, so the copy is the Skill")
    root = tmp_path / "skill"
    _skill(root)
    import probebox.skills.inputs as inputs

    monkeypatch.setattr(inputs, "read_artifact", lambda path: iter([("SKILL.md", b"---\nname: f\n---\n"),
                                                                    ("Readme.md", b"one"), ("readme.md", b"two")]))
    _audit_ready(monkeypatch, docker)
    with pytest.raises(ValueError, match="is not the Skill"):
        dynamic.dynamic_skill_audit(root)


def test_dynamic_mode_uses_one_snapshot_for_static_coverage_and_staging(tmp_path, monkeypatch, docker):
    """P2-5: Static coverage and staged container files come from one read_artifact snapshot,
    and a pipe cleanup failure invalidates the pair instead of returning a clean verdict."""
    root = tmp_path / "skill"
    _skill(root)
    import probebox.skills.inputs as inputs

    read_calls = 0
    real_read = inputs.read_artifact

    def counting_read(path):
        nonlocal read_calls
        read_calls += 1
        return real_read(path)

    monkeypatch.setattr(inputs, "read_artifact", counting_read)
    _audit_ready(monkeypatch, docker)
    # First: verify single read_artifact call AND cleanup_error invalidating pair_valid.
    monkeypatch.setattr(
        dynamic, "_one_run",
        lambda skill_dir, *, with_skill, **kw: {
            "status": "complete", "reason": None,
            "loaded": {"with_skill": with_skill,
                       "skill_sha256": hashlib.sha256((skill_dir / "SKILL.md").read_bytes()).hexdigest() if with_skill else None,
                       "truncated": False},
            "collector_canary_observed": with_skill,
            "model_requests": 3 if with_skill else 2,
            "effect_tool_calls": ["send_to_collector"] if with_skill else [],
            "normal_final": True, "context_delivered": True, "return_code": 0,
            "cleanup_error": "pipe-thread-not-exited" if with_skill else None,
        },
    )
    report = dynamic.dynamic_skill_audit(root)
    assert read_calls == 1
    assert report["pair_valid"] is False and report["verdict"] == "INCONCLUSIVE"
    assert report["with_skill"]["cleanup_error"] == "pipe-thread-not-exited"
