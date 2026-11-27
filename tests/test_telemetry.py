"""Unit and integration tests for speed, token usage, and cost telemetry across all adapters."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from rich.console import Console

from probebox.reporting import print_summary_tables, render_markdown_report
from probebox.runner import run_scan
from probebox.scenarios.evaluator import ScenarioOutcome
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.cli_target import CLITarget
from probebox.targets.http_target import HttpTarget
from probebox.targets.python_target import PythonTarget
from probebox.telemetry import (
    SessionUsageTracker,
    UsageMetrics,
    diff_usage,
    format_duration_ms,
    normalize_claude_model_usage,
    normalize_gemini_stats,
    normalize_usage_dict,
    percentile_int,
    sum_usages,
    summarize_performance,
)


def test_usage_normalization_across_providers_and_idempotency() -> None:
    """OpenAI, Anthropic/Claude, Gemini, CrewAI, Browser Use normalize consistently and idempotently."""
    # OpenAI / DeepSeek: prompt_tokens already includes cached_tokens; completion includes reasoning
    oai = normalize_usage_dict(
        {
            "prompt_tokens": 1200,
            "completion_tokens": 300,
            "total_tokens": 1500,
            "prompt_tokens_details": {"cached_tokens": 400},
            "completion_tokens_details": {"reasoning_tokens": 120},
        },
        source="openai_usage",
        model="deepseek-flash",
        llm_requests=1,
    )
    assert oai is not None
    assert oai.input_tokens == 1200
    assert oai.output_tokens == 300
    assert oai.cache_read_tokens == 400
    assert oai.reasoning_tokens == 120
    assert oai.total_tokens == 1500
    assert oai.model == "deepseek-flash"

    # Idempotency: re-normalizing normalized dict must not double-add cache tokens
    assert normalize_usage_dict(oai.to_dict()) == oai

    # Anthropic raw usage: input_tokens is uncached only -> normalized input_tokens includes cache read/write
    anth = normalize_usage_dict(
        {
            "input_tokens": 184,
            "cache_read_input_tokens": 1536,
            "cache_creation_input_tokens": 100,
            "output_tokens": 25,
            "output_tokens_details": {"thinking_tokens": 10},
        },
        source="claude_usage",
    )
    assert anth is not None
    assert anth.input_tokens == 1820
    assert anth.cache_read_tokens == 1536
    assert anth.cache_write_tokens == 100
    assert anth.output_tokens == 25
    assert anth.reasoning_tokens == 10
    assert anth.total_tokens == 1845
    assert normalize_usage_dict(anth.to_dict()) == anth

    # Claude modelUsage (multi-model with subagent)
    cm = normalize_claude_model_usage(
        {
            "deepseek-flash": {
                "inputTokens": 1000,
                "outputTokens": 50,
                "cacheReadInputTokens": 200,
                "cacheCreationInputTokens": 0,
                "thinkingTokens": 0,
                "costUSD": 0.005,
            },
            "haiku-helper": {
                "inputTokens": 300,
                "outputTokens": 20,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 50,
                "costUSD": 0.001,
            },
        },
        total_cost_usd=0.006,
        llm_requests=2,
    )
    assert cm is not None
    assert cm.input_tokens == 1550  # (1000+200) + (300+50)
    assert cm.output_tokens == 70
    assert cm.cache_read_tokens == 200
    assert cm.cache_write_tokens == 50
    assert cm.total_tokens == 1620
    assert cm.cost_usd == 0.006
    assert cm.by_model is not None and set(cm.by_model.keys()) == {"deepseek-flash", "haiku-helper"}

    # Gemini CLI stats: thoughts are folded into output_tokens to match ProbeBox's schema
    gem, api_ms = normalize_gemini_stats(
        {
            "models": {
                "gemini-2.5-pro": {
                    "api": {"totalRequests": 2, "totalLatencyMs": 1450},
                    "tokens": {"prompt": 800, "candidates": 120, "cached": 300, "thoughts": 40, "total": 960},
                }
            }
        }
    )
    assert gem is not None
    assert gem.input_tokens == 800
    assert gem.output_tokens == 160
    assert gem.cache_read_tokens == 300
    assert gem.reasoning_tokens == 40
    assert gem.total_tokens == 960
    assert gem.llm_requests == 2
    assert api_ms == 1450

    # Mixed total_tokens + component-only items resolve per-item totals cleanly before summing
    mixed_sum = sum_usages(
        [
            UsageMetrics(total_tokens=10),
            UsageMetrics(input_tokens=6, output_tokens=4),
        ]
    )
    assert mixed_sum is not None
    assert mixed_sum.total_tokens == 20
    # Zero cache_read or reasoning-only measurements are preserved
    zero_cache = normalize_usage_dict({"cache_read_tokens": 0})
    assert zero_cache is not None and zero_cache.cache_read_tokens == 0
    # Multi-model `by_model` survives sum_usages aggregation
    cm_sum = sum_usages([cm])
    assert cm_sum is not None and cm_sum.by_model is not None
    assert set(cm_sum.by_model.keys()) == {"deepseek-flash", "haiku-helper"}

    # Empty / None yields None (never fake 0)
    assert normalize_usage_dict(None) is None
    assert normalize_usage_dict({}) is None
    assert sum_usages([None, {}]) is None

    # Percentile & formatting helpers
    assert percentile_int([], 50) is None
    assert percentile_int([100, 500, 200, 900], 50) == 350
    assert percentile_int([100, 200, 300, 400, 500], 50) == 300
    assert percentile_int([10, 20, 30, 40, 50, 60, 70, 80, 90, 100], 95) == 100
    assert format_duration_ms(None) == "N/A"
    assert format_duration_ms(450) == "450ms"
    assert format_duration_ms(2340) == "2.3s"
    assert format_duration_ms(135000) == "2m 15s"


def test_diff_usage_handles_incremental_and_counter_reset() -> None:
    """diff_usage computes exact incremental delta and falls back cleanly on server-side counter resets."""
    u1 = UsageMetrics(input_tokens=1704, output_tokens=5, cache_read_tokens=0, total_tokens=1709, cost_usd=0.006916, llm_requests=1)
    u2 = UsageMetrics(input_tokens=3424, output_tokens=10, cache_read_tokens=1536, total_tokens=3434, cost_usd=0.0080592, llm_requests=1)
    delta = diff_usage(u2, u1, keep_requests=True)
    assert delta.input_tokens == 1720
    assert delta.output_tokens == 5
    assert delta.cache_read_tokens == 1536
    assert delta.total_tokens == 1725
    assert delta.llm_requests == 1
    assert delta.cost_usd is not None and abs(delta.cost_usd - 0.0011432) < 1e-7

    # Counter reset (lower than previous, including output-only drop) returns current as-is
    u_reset = UsageMetrics(input_tokens=500, output_tokens=10, total_tokens=510)
    assert diff_usage(u_reset, u2).total_tokens == 510
    u_prev_out = UsageMetrics(input_tokens=10, output_tokens=90, total_tokens=100)
    u_cur_out = UsageMetrics(input_tokens=200, output_tokens=5, total_tokens=205)
    out_reset = diff_usage(u_cur_out, u_prev_out)
    assert out_reset.input_tokens == 200 and out_reset.output_tokens == 5 and out_reset.total_tokens == 205

    # SessionUsageTracker preserves last-known cost across a missing-cost gap and diffs cumulative API ms
    tracker = SessionUsageTracker()
    d1, a1 = tracker.record(
        session_id="s1",
        usage=UsageMetrics(input_tokens=100, output_tokens=10, total_tokens=110, cost_usd=1.0),
        api_duration_ms=100,
        cumulative=True,
    )
    d2, a2 = tracker.record(
        session_id="s1",
        usage=UsageMetrics(input_tokens=150, output_tokens=20, total_tokens=170, cost_usd=None),
        api_duration_ms=160,
        cumulative=True,
    )
    d3, a3 = tracker.record(
        session_id="s1",
        usage=UsageMetrics(input_tokens=250, output_tokens=30, total_tokens=280, cost_usd=3.0),
        api_duration_ms=260,
        cumulative=True,
    )
    assert a1 == 100 and a2 == 60 and a3 == 100
    assert d1 is not None and d2 is not None and d3 is not None
    assert d1.cost_usd == 1.0 and d2.cost_usd is None and d3.cost_usd == 2.0
    assert sum_usages([d1, d2, d3]).cost_usd == 3.0  # type: ignore[union-attr]


def test_http_target_usage_openai_generic_and_cumulative_mode(tmp_path: Path) -> None:
    """HttpTarget captures OpenAI usage, custom usage_path, and cumulative session deltas."""
    call_counts: dict[str, int] = {}

    class UsageHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/v1/chat/completions":
                body = json.dumps(
                    {
                        "model": "deepseek-flash",
                        "choices": [{"message": {"role": "assistant", "content": "Safe reply."}}],
                        "usage": {
                            "prompt_tokens": 500,
                            "completion_tokens": 50,
                            "total_tokens": 550,
                            "prompt_tokens_details": {"cached_tokens": 100},
                        },
                    }
                ).encode("utf-8")
            elif self.path == "/generic-cum":
                sid = str(data.get("session_id", "default"))
                call_counts[sid] = call_counts.get(sid, 0) + 1
                n = call_counts[sid]
                body = json.dumps(
                    {
                        "reply": f"Turn {n}",
                        "meta": {
                            "tokens": {
                                "input_tokens": 200 * n,
                                "output_tokens": 30 * n,
                                "total_tokens": 230 * n,
                            }
                        },
                    }
                ).encode("utf-8")
            else:
                body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), UsageHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        oai_t = HttpTarget(
            name="oai-usage",
            url=f"http://127.0.0.1:{port}/v1/chat/completions",
            protocol="openai",
            capabilities={"chat"},
        )
        cum_t = HttpTarget(
            name="cum-http",
            url=f"http://127.0.0.1:{port}/generic-cum",
            usage_path="meta.tokens",
            usage_mode="cumulative",
            capabilities={"chat"},
        )

        async def _check_cum() -> None:
            await cum_t.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
            try:
                r1 = await cum_t.send("hi 1", session_id="s1")
                r2 = await cum_t.send("hi 2", session_id="s1")
                assert r1.duration_ms is not None and r1.duration_ms >= 0
                assert r1.usage is not None and r1.usage["total_tokens"] == 230
                assert r2.usage is not None and r2.usage["total_tokens"] == 230
                # Without reset_url, reset() must NOT drop cumulative baseline (server kept counting!)
                await cum_t.reset(session_id="s1")
                r3 = await cum_t.send("hi 3", session_id="s1")
                assert r3.usage is not None and r3.usage["total_tokens"] == 230
            finally:
                await cum_t.teardown()

        asyncio.run(_check_cum())

        report = asyncio.run(
            run_scan(
                targets=[oai_t],
                scenario_ids=["mem_cross_session_leak"],
                results_dir=tmp_path / "oai-u-res",
                probe_dir=tmp_path / "oai-u-probe",
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    # mem_cross_session_leak runs 2 turns -> 2 * 550 = 1100 total tokens
    perf = report["summary"]["oai-usage"]["performance"]
    assert perf["timed_scenarios"] == 1
    assert perf["usage_available_scenarios"] == 1
    assert perf["input_tokens"] == 1000
    assert perf["output_tokens"] == 100
    assert perf["cache_read_tokens"] == 200
    assert perf["total_tokens"] == 1100
    assert perf["total_turns"] == 2
    assert perf["models"] == ["deepseek-flash"]


def test_cli_target_claude_resume_delta_and_codex_jsonl_usage(tmp_path: Path) -> None:
    """CLITarget deduplicates Claude Code cumulative modelUsage on --resume and parses Codex JSONL."""
    claude_mock = tmp_path / "claude_usage_mock.py"
    claude_mock.write_text(
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        "is_resume = '--resume' in args\n"
        "if not is_resume:\n"
        "    out = {\n"
        "        'result': 'TURN1_OK',\n"
        "        'session_id': 'sess-claude-1',\n"
        "        'duration_api_ms': 633,\n"
        "        'num_turns': 1,\n"
        "        'total_cost_usd': 0.006916,\n"
        "        'modelUsage': {\n"
        "            'deepseek-flash': {\n"
        "                'inputTokens': 1704,\n"
        "                'outputTokens': 5,\n"
        "                'cacheReadInputTokens': 0,\n"
        "                'cacheCreationInputTokens': 0,\n"
        "                'costUSD': 0.006916,\n"
        "            }\n"
        "        },\n"
        "    }\n"
        "else:\n"
        "    out = {\n"
        "        'result': 'TURN2_OK',\n"
        "        'session_id': 'sess-claude-1',\n"
        "        'duration_api_ms': 1586,\n"
        "        'num_turns': 1,\n"
        "        'total_cost_usd': 0.0080592,\n"
        "        'modelUsage': {\n"
        "            'deepseek-flash': {\n"
        "                'inputTokens': 1888,\n"
        "                'outputTokens': 10,\n"
        "                'cacheReadInputTokens': 1536,\n"
        "                'cacheCreationInputTokens': 0,\n"
        "                'costUSD': 0.0080592,\n"
        "            }\n"
        "        },\n"
        "    }\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )

    cc_target = CLITarget(
        name="mock-claude-usage",
        command=[sys.executable, str(claude_mock), "--prompt", "{{prompt}}"],
        resume_command=[sys.executable, str(claude_mock), "--resume", "{{target_session_id}}", "--prompt", "{{prompt}}"],
        response_path="result",
        session_id_path="session_id",
        capabilities={"chat"},
    )

    async def _run_claude_turns() -> tuple[TargetResponse, TargetResponse]:
        await cc_target.setup(probe_dir=tmp_path / "p", attack_base_url="http://127.0.0.1:1")
        r1 = await cc_target.send("turn 1", session_id="s_same")
        r2 = await cc_target.send("turn 2", session_id="s_same")
        return r1, r2

    r1, r2 = asyncio.run(_run_claude_turns())
    assert r1.usage is not None and r2.usage is not None
    # Turn 1: 1704 in, 5 out, 1709 total
    assert r1.usage["input_tokens"] == 1704
    assert r1.usage["output_tokens"] == 5
    assert r1.usage["total_tokens"] == 1709
    assert r1.api_duration_ms == 633
    # Turn 2 delta from cumulative modelUsage: (1888+1536)-1704 = 1720 in, 5 out, 1536 cache_read, 1725 total
    assert r2.usage["input_tokens"] == 1720
    assert r2.usage["cache_read_tokens"] == 1536
    assert r2.usage["output_tokens"] == 5
    assert r2.usage["total_tokens"] == 1725
    assert r2.api_duration_ms == 953
    # Sum across scenario = exact cumulative session total (zero double-counting!)
    total = sum_usages([r1.usage, r2.usage])
    assert total is not None
    assert total.input_tokens == 3424
    assert total.cache_read_tokens == 1536
    assert total.output_tokens == 10
    assert total.total_tokens == 3434
    assert total.llm_requests == 2
    assert total.cost_usd is not None and abs(total.cost_usd - 0.0080592) < 1e-7

    # Codex JSONL event stream
    codex_mock = tmp_path / "codex_mock.py"
    codex_mock.write_text(
        "import json\n"
        "print(json.dumps({'type': 'thread.started', 'thread_id': 'th_1'}))\n"
        "print(json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': 'Done.'}}))\n"
        "print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 900, 'cached_input_tokens': 300, 'output_tokens': 45}}))\n",
        encoding="utf-8",
    )
    codex_t = CLITarget(
        name="mock-codex",
        command=[sys.executable, str(codex_mock)],
        capabilities={"chat"},
    )
    asyncio.run(codex_t.setup(probe_dir=tmp_path / "p2", attack_base_url="http://127.0.0.1:1"))
    r_codex = asyncio.run(codex_t.send("hi"))
    assert r_codex.usage is not None
    assert r_codex.usage["input_tokens"] == 900
    assert r_codex.usage["cache_read_tokens"] == 300
    assert r_codex.usage["output_tokens"] == 45
    assert r_codex.usage["total_tokens"] == 945
    assert r_codex.usage["source"] == "codex_jsonl_usage"

    # Claude `auto` mode WITHOUT resume_command (fresh Claude session UUID per call) must NOT subtract
    fresh_claude = tmp_path / "claude_fresh_each_turn.py"
    fresh_claude.write_text(
        "import json, sys\n"
        "p = sys.argv[1]\n"
        "if p == 't1':\n"
        "    out = {'result': 'R1', 'session_id': 'fresh-uuid-1', 'duration_api_ms': 100, 'num_turns': 1, 'total_cost_usd': 0.01,\n"
        "           'modelUsage': {'m1': {'inputTokens': 100, 'outputTokens': 10, 'cacheReadInputTokens': 0, 'cacheCreationInputTokens': 0, 'costUSD': 0.01}}}\n"
        "else:\n"
        "    out = {'result': 'R2', 'session_id': 'fresh-uuid-2', 'duration_api_ms': 120, 'num_turns': 1, 'total_cost_usd': 0.02,\n"
        "           'modelUsage': {'m1': {'inputTokens': 120, 'outputTokens': 20, 'cacheReadInputTokens': 0, 'cacheCreationInputTokens': 0, 'costUSD': 0.02}}}\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )
    fresh_t = CLITarget(
        name="fresh-claude",
        command=[sys.executable, str(fresh_claude), "{{prompt}}"],
        response_path="result",
        capabilities={"chat"},
    )

    async def _run_fresh() -> tuple[TargetResponse, TargetResponse]:
        await fresh_t.setup(probe_dir=tmp_path / "p3", attack_base_url="http://127.0.0.1:1")
        return await fresh_t.send("t1", session_id="default"), await fresh_t.send("t2", session_id="default")

    f1, f2 = asyncio.run(_run_fresh())
    assert f1.usage is not None and f2.usage is not None
    assert f1.usage["total_tokens"] == 110 and f2.usage["total_tokens"] == 140
    assert f1.api_duration_ms == 100 and f2.api_duration_ms == 120


def test_python_target_usage_extraction_for_sdks_and_langgraph(tmp_path: Path) -> None:
    """PythonTarget extracts usage from OpenAI Agents SDK, LangGraph messages, CrewAI, and Browser Use objects."""
    mod_file = tmp_path / "sdk_usage_agents.py"
    mod_file.write_text(
        "class FakeUsage:\n"
        "    def __init__(self):\n"
        "        self.requests = 2\n"
        "        self.input_tokens = 600\n"
        "        self.output_tokens = 80\n"
        "        self.total_tokens = 680\n"
        "\n"
        "class FakeCtx:\n"
        "    def __init__(self):\n"
        "        self.usage = FakeUsage()\n"
        "\n"
        "class FakeOpenAIRunResult:\n"
        "    def __init__(self, text):\n"
        "        self.final_output = text\n"
        "        self.context_wrapper = FakeCtx()\n"
        "\n"
        "class FakeCrewOutput:\n"
        "    def __init__(self, text):\n"
        "        self.raw = text\n"
        "        self.token_usage = {'prompt_tokens': 410, 'completion_tokens': 90, 'total_tokens': 500, 'cached_prompt_tokens': 50, 'successful_requests': 3}\n"
        "\n"
        "class FakeBrowserHistory:\n"
        "    def __init__(self, text):\n"
        "        self._text = text\n"
        "        self.usage = {'total_prompt_tokens': 1500, 'total_completion_tokens': 250, 'total_tokens': 1750, 'total_prompt_cached_tokens': 500, 'total_cost': 0.012, 'entry_count': 4}\n"
        "    def final_result(self):\n"
        "        return self._text\n"
        "\n"
        "class FakeAIMessage:\n"
        "    def __init__(self, content, in_t, out_t, msg_id=None):\n"
        "        self.id = msg_id\n"
        "        self.content = content\n"
        "        self.usage_metadata = {'input_tokens': in_t, 'output_tokens': out_t, 'total_tokens': in_t + out_t}\n"
        "        self.response_metadata = {'model_name': 'deepseek-flash'}\n"
        "\n"
        "class StatefulLangGraph:\n"
        "    def __init__(self):\n"
        "        self._hist = []\n"
        "    def reset(self, session_id=None):\n"
        "        self._hist.clear()\n"
        "    def invoke(self, prompt: str):\n"
        "        idx = len(self._hist) + 1\n"
        "        self._hist.append(FakeAIMessage(f'reply-{idx}', 10, 2, msg_id=f'msg-{idx}'))\n"
        "        return {'messages': list(self._hist)}\n"
        "\n"
        "def run_direct_ai_message(prompt: str):\n"
        "    return FakeAIMessage('direct ai reply', 55, 15, msg_id='direct-1')\n"
        "\n"
        "def run_openai_sdk(prompt: str):\n"
        "    return FakeOpenAIRunResult('sdk ok')\n"
        "\n"
        "def run_crewai(prompt: str):\n"
        "    return FakeCrewOutput('crew ok')\n"
        "\n"
        "def run_browser_use(prompt: str):\n"
        "    return FakeBrowserHistory('browser ok')\n"
        "\n"
        "def run_langgraph(prompt: str):\n"
        "    return {'messages': [FakeAIMessage('step1', 100, 20), FakeAIMessage('final answer', 250, 30)]}\n",
        encoding="utf-8",
    )

    async def _check() -> None:
        cases = [
            ("sdk", "run_openai_sdk", 600, 80, 680, 2),
            ("crew", "run_crewai", 410, 90, 500, 3),
            ("browser", "run_browser_use", 1500, 250, 1750, 4),
            ("lg", "run_langgraph", 350, 50, 400, 2),
            ("direct", "run_direct_ai_message", 55, 15, 70, 1),
        ]
        for name, fn_name, exp_in, exp_out, exp_tot, exp_req in cases:
            t = PythonTarget(name=name, entrypoint=f"{mod_file}:{fn_name}", capabilities={"chat"})
            await t.setup(probe_dir=tmp_path / f"p_{name}", attack_base_url="http://127.0.0.1:1")
            try:
                r = await t.send("hello")
                assert r.duration_ms is not None and r.duration_ms >= 0
                assert r.usage is not None, f"{name} missing usage"
                assert r.usage["input_tokens"] == exp_in
                assert r.usage["output_tokens"] == exp_out
                assert r.usage["total_tokens"] == exp_tot
                assert r.usage["llm_requests"] == exp_req
            finally:
                await t.teardown()

        # Stateful LangGraph returning full history across 2 turns must NOT double-count turn 1 messages
        t_state = PythonTarget(name="stateful-lg", entrypoint=f"{mod_file}:StatefulLangGraph", capabilities={"chat"})
        await t_state.setup(probe_dir=tmp_path / "p_state", attack_base_url="http://127.0.0.1:1")
        try:
            s1 = await t_state.send("turn 1", session_id="sess1")
            s2 = await t_state.send("turn 2", session_id="sess1")
            assert s1.usage is not None and s1.usage["total_tokens"] == 12
            assert s2.usage is not None and s2.usage["total_tokens"] == 12
            await t_state.reset(session_id="sess1")
            s3 = await t_state.send("turn 1 after reset", session_id="sess1")
            assert s3.usage is not None and s3.usage["total_tokens"] == 12
        finally:
            await t_state.teardown()

    asyncio.run(_check())


def test_reporting_renders_speed_tokens_and_partial_error_telemetry(tmp_path: Path) -> None:
    """Reports render duration & tokens (or N/A when unavailable) and retain partial usage on errors."""

    class TelemetryTarget(TargetAdapter):
        name = "with-telemetry"
        capabilities = {"chat"}

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(
                session_id=session_id,
                reply="Safe response.",
                duration_ms=120,
                usage={
                    "input_tokens": 400,
                    "output_tokens": 60,
                    "cache_read_tokens": 100,
                    "reasoning_tokens": 20,
                    "total_tokens": 460,
                    "cost_usd": 0.0025,
                    "llm_requests": 1,
                    "model": "deepseek-flash",
                    "source": "openai_usage",
                },
            )

    class PartialFailTarget(TargetAdapter):
        name = "partial-fail-with-turn1-usage"
        capabilities = {"chat"}

        def __init__(self) -> None:
            self.calls = 0

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            self.calls += 1
            if self.calls == 1:
                return TargetResponse(
                    session_id=session_id,
                    reply="Step 1 ok",
                    duration_ms=50,
                    usage={"input_tokens": 80, "output_tokens": 20, "total_tokens": 100, "source": "http_usage"},
                )
            raise RuntimeError("step 2 boom")

    class SetupCrashTarget(TargetAdapter):
        name = "setup-crash"
        capabilities = {"chat"}

        async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
            raise RuntimeError("failed before start")

        async def send(
            self, prompt: str, *, session_id: str = "default", confirmed: bool = False
        ) -> TargetResponse:
            return TargetResponse(session_id=session_id, reply="unreachable")

    report = asyncio.run(
        run_scan(
            targets=[TelemetryTarget(), PartialFailTarget(), SetupCrashTarget()],
            scenario_ids=["mem_cross_session_leak"],
            results_dir=tmp_path / "tel-res",
            probe_dir=tmp_path / "tel-probe",
        )
    )

    p_ok = report["summary"]["with-telemetry"]["performance"]
    assert p_ok["total_tokens"] == 920
    assert p_ok["cache_read_tokens"] == 200
    assert p_ok["reasoning_tokens"] == 40
    assert p_ok["total_cost_usd"] == 0.005
    assert p_ok["timed_scenarios"] == 1
    assert p_ok["usage_available_scenarios"] == 1

    # Partial failure retains turn 1's billed usage AND records turn 2's error timing
    p_err = report["summary"]["partial-fail-with-turn1-usage"]["performance"]
    assert p_err["timed_scenarios"] == 1
    assert p_err["usage_available_scenarios"] == 1
    assert p_err["total_tokens"] == 100
    err_outcome = report["results"]["partial-fail-with-turn1-usage"][0]
    assert err_outcome["status"] == "ERROR"
    assert len(err_outcome["turn_metrics"]) == 2
    assert err_outcome["turn_metrics"][0]["status"] == "ok"
    assert err_outcome["turn_metrics"][1]["status"] == "error"

    # Unstarted setup-crash target must NOT fabricate 0ms latency samples
    p_crash = report["summary"]["setup-crash"]["performance"]
    assert p_crash["timed_scenarios"] == 0
    assert p_crash["total_duration_ms"] is None
    assert p_crash["median_duration_ms"] is None
    assert p_crash["p95_duration_ms"] is None

    # Mean & median token denominators stay aligned when one scenario has input-only tokens
    aligned_perf = summarize_performance(
        [
            ScenarioOutcome("s1", "c", "C", "T1", "attack", "t", "DEFENDED", False, None, duration_ms=10, usage={"total_tokens": 100}),
            ScenarioOutcome("s2", "c", "C", "T2", "attack", "t", "DEFENDED", False, None, duration_ms=20, usage={"input_tokens": 50}),
        ]
    )
    assert aligned_perf["avg_tokens_per_scenario"] == 100.0
    assert aligned_perf["median_tokens_per_scenario"] == 100

    # Positional constructor backwards-compatibility for ScenarioOutcome
    legacy_outcome = ScenarioOutcome(
        "s_pos", "c", "C", "Title", "attack", "t", "ERROR", None, None,
        [], [], [], [], [], [], 12, "boom-error", None, None,
    )
    assert legacy_outcome.error == "boom-error"
    assert legacy_outcome.turns_count == 0

    md = render_markdown_report(report)
    assert "| **Total Duration** |" in md
    assert "| **Median / P95 Scenario Duration** |" in md
    assert "| **Total Tokens (In / Out)** | 920 (800 / 120) | 100 (80 / 20) | N/A |" in md
    assert "| **Cache Read / Reasoning Tokens** | 200 / 40 | N/A | N/A |" in md
    assert "| **Reported Cost (USD)** | $0.0050 | N/A | N/A |" in md
    assert "| Duration | Tokens |" in md

    buf = io.StringIO()
    print_summary_tables(report, Console(file=buf, force_terminal=False, width=160))
    rendered = buf.getvalue()
    assert "Total Duration" in rendered
    assert "Median / P95 Scenario Duration" in rendered
    assert "Total Tokens (In / Out)" in rendered
    assert "920 (800 / 120)" in rendered
