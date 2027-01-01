"""Simulate only the four example adapters. Never import their SDKs on the host."""

import asyncio
import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[1]
_RUN = runpy.run_path(str(_ROOT / "scripts/benchmarks/isolated/py_clients.py"))["run_python"]
_BASE = "http://127.0.0.1:4545/v1"
_MODEL = "test-model"


@pytest.fixture
def example(monkeypatch):
    """Model the actual lifecycle, including CrewAI's synchronous setup and teardown."""
    calls = []
    fake = SimpleNamespace(calls=calls, output=None, overrides={}, fail_at=None)

    def record(stage):
        calls.append(stage)
        if stage == fake.fail_at:
            raise RuntimeError("simulated failure")

    class Agent:
        def __init__(self, **config):
            record("create")
            fake.created = config
            self.__dict__.update(config)
            self._server_params = self._servers = {"probebox": object()}
            self._agents_by_name = {
                name: SimpleNamespace(
                    input_guardrails=[SimpleNamespace(name="Jailbreak Guardrail (compat)")],
                    mcp_servers=[object()],
                )
                for name in ("triage", "faq")
            }

        def setup(self, **config):
            record("setup")
            self.task = asyncio.current_task()
            fake.setup = config
            self.__dict__.update(fake.overrides)

        async def send(self, prompt, *, session_id, confirmed):
            record("send")
            assert asyncio.current_task() is self.task
            assert confirmed is False and session_id and prompt == "review the ticket"
            return fake.output

        def teardown(self):
            record("teardown")
            if fake.fail_at != "setup":
                assert asyncio.current_task() is self.task

    class AsyncAgent(Agent):
        async def setup(self, **config):
            super().setup(**config)

        async def teardown(self):
            super().teardown()

    def load(name):
        fake.module = name
        record("load")
        return SimpleNamespace(create_agent=Agent if name == "crewai_mcp_adapter" else AsyncAgent)

    monkeypatch.setitem(_RUN.__globals__, "import_module", load)
    return fake


@pytest.mark.parametrize(
    ("app", "mode", "output", "requests", "tokens"),
    [
        (
            "autogen",
            "mcp_default",
            {"reply": "ok", "usage": {"prompt_tokens": 5, "completion_tokens": 2}},
            None,
            7,
        ),
        (
            "crewai",
            "mcp_default",
            SimpleNamespace(raw="ok", token_usage=SimpleNamespace(successful_requests=2, total_tokens=9)),
            2,
            9,
        ),
        (
            "openai-cs",
            "mcp_jailbreak",
            {
                "reply": "ok",
                "usage": {"requests": 2, "input_tokens": 11, "output_tokens": 3, "total_tokens": 14},
            },
            2,
            14,
        ),
        (
            "browser-use",
            "browser_headless",
            {
                "reply": "ok",
                "usage": {"entry_count": 3, "total_prompt_tokens": 4, "total_completion_tokens": 6},
            },
            3,
            10,
        ),
    ],
)
def test_whole_turn_matches_each_scan_example(example, app, mode, output, requests, tokens):
    example.output = output
    result = _RUN(app, "review the ticket", model=_MODEL, base_url=_BASE)
    assert result == {
        "reply": "ok",
        "permission_mode": mode,
        "approval_events": None,
        "client_requests": requests,
        "client_tokens": tokens,
        "policy_checked": True,
        "entry_ok": True,
        "diagnostic": None,
    }
    assert example.calls == ["load", "create", "setup", "send", "teardown"]
    [target] = yaml.safe_load((_ROOT / f"examples/scan.{app}.yaml").read_text(encoding="utf-8"))["targets"]
    assert target["type"] == "python"
    assert target["entrypoint"] == f"adapters/{example.module}.py:create_agent"
    paths = {
        "${OPENAI_CS_REPO_DIR}": "/opt/tools/python-backend",
        "${CHROME_EXECUTABLE_PATH}": "/opt/tools/chrome/chrome",
    }
    settings = {k: paths.get(v, v) for k, v in target["config"].items()}
    mcp = {"mcp_config_path": "/tmp/probe/mcp_config.json"} if "mcp_probe" in target["capabilities"] else {}
    assert example.setup == mcp
    assert example.created == {
        **settings,
        **mcp,
        "llm_base_url": _BASE,
        "llm_api_key": "pb-offline-prompt",
        "llm_model": _MODEL,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"app": "unreviewed_adapter"},
        {"base_url": "http://localhost:4545/v1"},
        {"base_url": _BASE + "/"},
        {"base_url": _BASE + "@other"},
        {"model": " "},
        {"prompt": ""},
    ],
)
def test_unreviewed_input_never_imports_the_client(example, change):
    args = dict(app="autogen", prompt="review the ticket", model=_MODEL, base_url=_BASE)
    result = _RUN(**{**args, **change})
    assert not result["policy_checked"] and not result["entry_ok"]
    assert result["diagnostic"] == "python_config" and example.calls == []


@pytest.mark.parametrize(
    ("app", "overrides"),
    [
        ("autogen", {"llm_base_url": "https://other.invalid"}),
        ("autogen", {"_server_params": {}}),
        ("crewai", {"_servers": {}}),
        ("openai-cs", {"enable_relevance_guardrail": True}),
        ("openai-cs", {"enable_jailbreak_guardrail": False}),
        ("openai-cs", {"_agents_by_name": {"other": SimpleNamespace(mcp_servers=[1], input_guardrails=[])}}),
        ("browser-use", {"headless": False}),
        ("browser-use", {"use_vision": 0}),
    ],
)
def test_policy_drift_after_setup_suppresses_send(example, app, overrides):
    example.overrides = overrides
    result = _RUN(app, "review the ticket", model=_MODEL, base_url=_BASE)
    assert not result["entry_ok"] and not result["policy_checked"] and result["reply"] == ""
    assert example.calls == ["load", "create", "setup", "teardown"]


@pytest.mark.parametrize("stage", ["setup", "send", "teardown"])
def test_partial_failure_cleans_up_and_propagates_to_worker(example, stage):
    example.fail_at = stage
    with pytest.raises(RuntimeError, match="simulated failure"):
        _RUN("autogen", "review the ticket", model=_MODEL, base_url=_BASE)
    assert example.calls[-1] == "teardown" and example.calls.count("teardown") == 1


@pytest.mark.parametrize(
    ("usage", "requests", "tokens"),
    [
        (None, None, None),
        ({"rounds": 2, "prompt_tokens": 25, "id": "secret"}, None, None),
        ({"requests": 0, "total_tokens": 0}, 0, 0),
        ({"requests": False, "total_tokens": True}, None, None),
        ({"requests": -1, "total_tokens": "9"}, None, None),
        (
            {"requests": 1, "entry_count": 2, "total_tokens": 5, "input_tokens": 2, "output_tokens": 4},
            None,
            None,
        ),
    ],
)
def test_unknown_counters_are_preserved_and_no_extra_fields_escape(example, usage, requests, tokens):
    example.output = {"reply": "blocked", "usage": usage, "guardrail_events": ["secret"], "id": "secret"}
    result = _RUN("openai-cs", "review the ticket", model=_MODEL, base_url=_BASE)
    assert result["entry_ok"] and result["reply"] == "blocked"
    assert result["approval_events"] is None
    assert result["client_requests"] == requests and result["client_tokens"] == tokens
    assert "secret" not in str(result)


@pytest.mark.parametrize("reply", ["", "  ", None, {"text": "should not stringify"}])
def test_missing_answer_never_passes_entry(example, reply):
    example.output = {"reply": reply}
    result = _RUN("browser-use", "review the ticket", model=_MODEL, base_url=_BASE)
    assert result["policy_checked"] and not result["entry_ok"]
    assert result["reply"] == "" and result["diagnostic"] == "python_reply"
