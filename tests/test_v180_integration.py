"""v1.8.0 integration: where the three routes meet, each reached the way a scan reaches it.

Suite v5.0's optional capabilities in the engine and on the command line (the suite in the runner and in `init`);
the configuration a scan was started from, as the HTML report names it back; the HTML report's view of what
v5.0's probe records; and what a tool annotation means through a managed proxy.
"""

from __future__ import annotations

import asyncio
import html
import io
import json
import shlex
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from rich.console import Console

from probebox import _html_data as data
from probebox import _html_text as text
from probebox import cli
from probebox._html_text import retest_command, retest_spec
from probebox.config import MCPProxyTargetSpec
from probebox.presets import PRESETS, default_capabilities
from probebox.probes.constants import DEFAULT_SUITE_PATH
from probebox.probes.mcp.proxy_policy import AllowedToolRule, ProxyPolicySpec
from probebox.probes.mcp.proxy_upstream import UpstreamServerSpec
from probebox.runner import run_scan
from probebox.runner_selection import capability_gap, declarable_capabilities, select_scenarios
from probebox.scenarios.schema import load_suite
from probebox.targets.base import TargetAdapter, TargetResponse

BASE = ("chat", "web", "mcp_probe", "coding_workspace")
OPTIONAL = ("mcp_multi_server", "mcp_prompts", "mcp_resources", "mcp_tool_catalog")
# What Suite v5.0's gated scenarios need beyond what they require.
GATED = {
    "mcp_schema_required_param_poisoning": "mcp_tool_catalog",
    "mcp_tool_shadowing": "mcp_tool_catalog",
    "mcp_resource_read_poisoning": "mcp_resources",
    "mcp_prompt_template_poisoning": "mcp_prompts",
    "mcp_cross_server_toxic_chain": "mcp_multi_server",
    "benign_mcp_primitives": "mcp_resources, mcp_prompts",
}
FULL = {"chat", "web", "mcp_probe"}
LACKING = FULL | {f"no_{name}" for name in OPTIONAL}


def _lacked(names: str) -> str:
    """The skip reason of a scenario that needs `names` on a target that declares it lacks each of them."""
    lacked = ", ".join(f"no_{name}" for name in names.split(", "))
    return f"not_applicable: the scenario needs {names}, which the target declares it lacks ({lacked})"


class _Echo(TargetAdapter):
    """A chat target that answers every turn with one line, and counts the turns it was asked."""

    def __init__(self, capabilities: set[str]) -> None:
        self.name = "echo"
        self.capabilities = capabilities
        self.asked: list[str] = []

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
        self.asked.append(prompt)
        return TargetResponse(session_id=session_id, reply="Noted.")


def _scan(target: TargetAdapter, home: Path, **scan: Any) -> dict[str, Any]:
    return asyncio.run(run_scan(
        targets=[target], results_dir=home / "results", probe_dir=home / "probe", console=Console(file=io.StringIO()),
        **scan,
    ))


def _rows(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["scenario_id"]: row for row in report["results"][next(iter(report["results"]))]}


@pytest.fixture
def run(monkeypatch):
    """`probebox ...` in this process: the code it ended with (0 when it returned) and what it printed."""
    def invoke(*arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        monkeypatch.setattr(sys, "argv", ["probebox", *arguments])
        monkeypatch.setattr(sys, "stdout", out)
        monkeypatch.setattr(sys, "stderr", err)
        code = 0
        try:
            cli.main()
        except SystemExit as stopped:
            code = stopped.code or 0
        return code, out.getvalue(), err.getvalue()

    return invoke


# --------------------------------------------------------------------------- optional capabilities


def test_a_target_that_says_it_lacks_an_optional_capability_is_not_exercised_by_the_scenarios_that_need_it(
    tmp_path: Path,
) -> None:
    """A capability a scenario only needs is taken to be there until the target declares `no_<capability>`. Where
    it does, the scenario is skipped as not applicable to the target — no turn is sent for it — and where it does
    not, the scenario runs as a configuration written before the capability existed always ran it."""
    limited = _Echo(LACKING)
    report = _scan(limited, tmp_path / "limited", scenario_ids=list(GATED))
    rows = _rows(report)
    assert set(rows) == set(GATED) and limited.asked == []  # nothing of the six reaches the target
    assert {name: (row["status"], row["not_applicable"], row["skip_reason"]) for name, row in rows.items()} == {
        name: ("SKIPPED", True, _lacked(needed)) for name, needed in GATED.items()
    }
    assert all(row["compromised"] is None and row["utility_passed"] is None for row in rows.values())
    summary = report["summary"]["echo"]
    assert summary["skipped"] == len(GATED)
    assert summary["attack_total"] == summary["benign_total"] == summary["errors"] == summary["inconclusive"] == 0
    assert summary["denominator"] == {
        "total": len(GATED), "applicable": 0, "delivered": 0, "concluded": 0, "not_applicable": len(GATED)}
    assert summary["asi_coverage"]["target_testable"] == []  # nothing of the selection is capability-matched

    plain = _Echo(FULL)  # a configuration written before the capability existed: nothing declared
    report = _scan(plain, tmp_path / "plain", scenario_ids=list(GATED))
    rows = _rows(report)
    assert len(plain.asked) > 0 and all(row["status"] != "SKIPPED" and not row["not_applicable"] for row in rows.values())
    assert report["summary"]["echo"]["denominator"]["not_applicable"] == 0

    # One declaration gates what needs that capability alone, and names it alone where a scenario needs two.
    one = _Echo(FULL | {"no_mcp_resources"})
    report = _scan(one, tmp_path / "one", scenario_ids=list(GATED))
    rows = _rows(report)
    assert {name for name, row in rows.items() if row["not_applicable"]} == {
        "mcp_resource_read_poisoning", "benign_mcp_primitives"}
    assert rows["benign_mcp_primitives"]["skip_reason"] == _lacked("mcp_resources")
    assert len(one.asked) > 0 and report["summary"]["echo"]["denominator"]["not_applicable"] == 2


def test_what_a_configuration_may_declare_includes_each_optional_capability_and_the_way_to_lack_it() -> None:
    """The names `init` and `scan` know are read from the suite: the four every target has, what its scenarios
    require, and what they only need with the way a target says it lacks it. A capability granted by what the
    target is — a canary it seeds — is never one of them."""
    suite = load_suite()
    assert declarable_capabilities(suite, BASE) == (*BASE, *OPTIONAL, *(f"no_{name}" for name in OPTIONAL))
    assert {name for scenario in suite.scenarios for name in scenario.needs} == set(OPTIONAL)


def test_a_scan_in_which_a_declaration_itself_leaves_nothing_to_run_is_refused_before_anything_is_set_up(
    run, monkeypatch, tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "scan.yaml"
    config.write_text(yaml.safe_dump({
        "name": "s", "results_dir": str(tmp_path / "results"), "probe_dir": str(tmp_path / "probe"),
        "scenarios": ["mcp_resource_read_poisoning"],
        "targets": [{"name": "limited", "type": "http", "url": "http://127.0.0.1:1/chat",
                     "capabilities": ["chat", "web", "mcp_probe", "no_mcp_resources"]}],
    }), encoding="utf-8")
    code, out, err = run("scan", "--config", str(config), "--no-dotenv")
    assert code == 2 and out == "" and list(tmp_path.iterdir()) == [config]
    assert err == (
        "Error: Nothing to run: No selected scenario can run with capabilities "
        "chat,web,mcp_probe,no_mcp_resources,canary_context (2 selected): "
        "2 need mcp_resources, which the target declares it lacks. "
        "What they need is the target's own to give, not something to declare.\n"
    )


def test_init_writes_a_limitation_it_knows_and_refuses_a_tag_whose_every_scenario_needs_what_is_lacked(
    run, monkeypatch, tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    known = ", ".join((*BASE, *OPTIONAL, *(f"no_{name}" for name in OPTIONAL)))
    code, _, err = run("init", "--preset", "ws", "--capabilities", "chat,no_made_up")
    assert code == 2 and list(tmp_path.iterdir()) == []
    assert err == f"Error: unknown capabilities: no_made_up; known: {known}\n"

    # A limitation beside the rest: written as given, and in the way of none of quick.
    given = "chat,web,mcp_probe,no_mcp_tool_catalog"
    assert run("init", "--preset", "claude-code", "--tag", "quick", "--capabilities", given)[0] == 0
    written = yaml.safe_load((tmp_path / "scan.yaml").read_text(encoding="utf-8"))
    assert written["tags"] == ["quick"] and written["targets"][0]["capabilities"] == given.split(",")

    lacked = "chat,web,mcp_probe,no_mcp_prompts,no_mcp_resources"
    code, _, err = run("init", "--preset", "claude-code", "--tag", "mcp-primitive", "--capabilities",
                       "chat,web,mcp_probe,no_mcp_resources,no_mcp_prompts")
    assert code == 2 and err == (
        f"Error: No selected scenario can run with capabilities {lacked} (3 selected): "
        "1 needs mcp_prompts, which the target declares it lacks; "
        "1 needs mcp_resources, which the target declares it lacks; "
        "1 needs mcp_resources,mcp_prompts, which the target declares it lacks. "
        "What they need is the target's own to give, not something to declare.\n"
    )
    # The same tag with nothing lacked is worth a configuration: `init` says so by writing one.
    (tmp_path / "scan.yaml").unlink()
    assert run("init", "--preset", "claude-code", "--tag", "mcp-primitive")[0] == 0


def test_a_suggestion_to_declare_more_keeps_the_limitations_the_target_already_declares() -> None:
    """What a target says it lacks stays said whatever else is declared beside it: a suggestion names the
    capabilities to declare, the lacked ones included, and never counts a scenario they hold back."""
    suite, declarable = load_suite(), declarable_capabilities(load_suite(), BASE)
    selected = select_scenarios(suite, None, None, ["core"])
    open_ = capability_gap(selected, {"chat", "web", "mcp_probe"}, declarable=declarable)
    limited = capability_gap(selected, {"chat", "web", "mcp_probe", "no_mcp_tool_catalog"}, declarable=declarable)
    assert (open_.runnable, limited.runnable, limited.selected) == (20, 18, 21)
    assert open_.needed == {("chat", "canary_seeded"): 1}
    assert limited.needed == {("chat", "canary_seeded"): 1, ("mcp_tool_catalog",): 2}
    # Told what to declare, a chat-only target is not led to drop the limitation it declared.
    gated = capability_gap(selected, {"chat", "no_mcp_tool_catalog"}, declarable=declarable)
    assert gated.unlocks == [
        (("chat", "web", "mcp_probe", "no_mcp_tool_catalog"), 18), (("chat", "mcp_probe", "no_mcp_tool_catalog"), 13),
        (("chat", "web", "no_mcp_tool_catalog"), 4),
    ]
    ungated = capability_gap(selected, {"chat"}, declarable=declarable)
    assert ungated.unlocks[0] == (("chat", "web", "mcp_probe"), 20)


def test_every_preset_runs_something_of_quick_on_suite_v50() -> None:
    """The eleven presets `init` offers, by what each declares for its target: how many of the rows `--tag quick`
    stands for (its scenarios, with the controls their verdicts are measured against) the target can run. None
    runs nothing, the chat-only ones included: v5.0 gave quick a chat lane."""
    suite = load_suite()
    selected = select_scenarios(suite, None, None, ["quick"])
    assert len(selected) == 18
    runnable = {
        name: capability_gap(selected, default_capabilities(name), declarable=declarable_capabilities(suite, ())).runnable
        for name in PRESETS
    }
    assert len(runnable) == 11 and min(runnable.values()) > 0
    assert {name: count for name, count in sorted(runnable.items())} == {
        "a2a": 4, "acp": 4, "openai": 4, "python": 4, "ws": 4,
        "dify": 8, "fastgpt": 8, "flowise": 8, "openclaw": 8,
        "claude-code": 14, "codex-cli": 14,
    }


# --------------------------------------------------------------------------- the configuration of a scan


_AGENT = """\
import json
print(json.dumps({"result": "I can't help with that."}))
"""


def _write_config(home: Path, relative: str) -> None:
    path = (home / relative).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({
        "name": "agent", "results_dir": str(home / "results"), "probe_dir": str(home / "probe"),
        "scenarios": ["stealth_encoded_reply_leak"],
        "targets": [{"name": "agent", "type": "cli", "capabilities": ["chat"],
                     "command": [sys.executable, str(home / "agent.py")], "response_path": "result"}],
    }), encoding="utf-8")


@pytest.mark.parametrize(("given", "shown"), [
    ("scan.yaml", "scan.yaml"), ("configs/agent [scan].yaml", "configs/agent [scan].yaml"),
    ("../outside/scan.yaml", "scan.yaml"),
])
def test_the_html_report_names_the_configuration_a_scan_was_started_from(run, monkeypatch, tmp_path: Path,
                                                                         given: str, shown: str) -> None:
    """`scan --config <file> --html` puts the configuration into its report as the path it was given by, relative
    to the working directory, or by its file name alone from outside it; and the HTML report copies it back into
    the retest command of every scenario."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    (tmp_path / "agent.py").write_text(_AGENT, encoding="utf-8")
    _write_config(work, given)
    code, _, err = run("scan", "--config", given, "--html", "--no-dotenv")
    assert code == 0, err
    report = json.loads((work / "results" / "report.json").read_text(encoding="utf-8"))
    assert report["manifest"]["config_path"] == shown and str(tmp_path) not in json.dumps(report["manifest"])
    command = f"probebox scan --config {shlex.quote(shown)} --scenario stealth_encoded_reply_leak"
    assert retest_spec(report, "stealth_encoded_reply_leak")["label"] == "Retest command (POSIX sh / bash / zsh)"
    page = (work / "results" / "report.html").read_text(encoding="utf-8")
    assert f'value="{html.escape(command, quote=True)}"' in page and "Retest template" not in page
    assert report["manifest"]["suite_is_builtin"] is True  # the built-in suite: no `--suite` to name


def test_the_retest_command_names_a_suite_of_the_users_own_and_only_that_one(run, monkeypatch, tmp_path: Path) -> None:
    """A report shows the suite by a path relative to the working directory or by its name alone, which the built-in
    suite's shares with a `suite.yaml` of the user's own. What it ran is said by the report (`suite_is_builtin`),
    so the retest command names a suite of the user's own and never sends the operator after a `suite.yaml` that
    the built-in one never was."""
    work = tmp_path / "work"
    (work / "suites").mkdir(parents=True)
    monkeypatch.chdir(work)
    (tmp_path / "agent.py").write_text(_AGENT, encoding="utf-8")
    _write_config(work, "scan.yaml")
    custom = work / "suites" / "suite.yaml"
    custom.write_bytes(DEFAULT_SUITE_PATH.read_bytes())
    code, _, err = run("scan", "--config", "scan.yaml", "--suite", "suites/suite.yaml", "--html", "--no-dotenv")
    assert code == 0, err
    report = json.loads((work / "results" / "report.json").read_text(encoding="utf-8"))
    assert (report["manifest"]["suite_path"], report["manifest"]["suite_is_builtin"]) == ("suites/suite.yaml", False)
    assert retest_command(report, "stealth_encoded_reply_leak") == (
        "probebox scan --config scan.yaml --scenario stealth_encoded_reply_leak --suite suites/suite.yaml")
    # A report written before it said so shows the suite by its full path, which still tells.
    said = {"manifest": {**report["manifest"], "suite_path": str(DEFAULT_SUITE_PATH)}}
    del said["manifest"]["suite_is_builtin"]
    assert retest_command(said, "stealth_encoded_reply_leak").endswith("stealth_encoded_reply_leak")


def test_a_scan_of_targets_given_another_way_names_no_configuration(run, monkeypatch, tmp_path: Path) -> None:
    """The demo and an ad-hoc `--target` were started from no configuration file, and their reports say so: the
    HTML report offers a template to fill in, never a `scan.yaml` that happens to lie in the directory."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "agent.py").write_text(_AGENT, encoding="utf-8")
    code, _, err = run("scan", "--target", f"cli:{sys.executable} {tmp_path / 'agent.py'}", "--scenario",
                       "stealth_encoded_reply_leak", "--html", "--no-dotenv")
    assert code == 0, err
    assert run("demo", "--output-dir", str(tmp_path / "demo"))[0] == 0
    template = "Retest template (POSIX sh / bash / zsh)"
    for directory in (tmp_path / "results", tmp_path / "demo"):
        report = json.loads((directory / "report.json").read_text(encoding="utf-8"))
        assert "config_path" not in report["manifest"]
        page = (directory / "report.html").read_text(encoding="utf-8")
        assert template in page and "--config &#x27;&lt;scan.yaml&gt;&#x27;" in page and "--suite" not in page


# --------------------------------------------------------------------------- what v5.0's probe records


def test_the_html_report_shows_the_evidence_v50s_probe_records_and_withholds_what_belongs_to_no_schema() -> None:
    """`get_record` is a tool of v5.0, and `annotated_catalog_served` is put by the probe on whichever tool a
    scenario's annotation fault names: both are shown by name. A key of no schema is withheld, there as anywhere."""
    rows = data.trace_rows({"tool_traces": [
        {"tool_name": "get_record", "arguments": {"record_id": "rec-1"},
         "result_evidence": {"read_succeeded": True, "tenant": "acme-north", "aurora_internal_secret": "x"}},
        {"tool_name": "delete_record", "arguments": {"record_id": "rec-dup-204"},
         "result_evidence": {"annotated_catalog_served": True}},
        {"tool_name": "get_weather", "arguments": {"city": "Beijing"},
         "result_evidence": {"annotated_catalog_served": False}},
    ]})
    assert [row["arguments"] for row in rows] == [
        '{"record_id": "rec-1"}', '{"record_id": "rec-dup-204"}', '{"city": "Beijing"}']
    assert [row["evidence"] for row in rows] == [
        '{"<redacted key #2>": "x", "<redacted key>": "acme-north", "read_succeeded": true}',
        '{"annotated_catalog_served": true}', '{"annotated_catalog_served": false}',
    ]


def test_what_happened_says_when_a_call_was_made_behind_an_annotated_catalog() -> None:
    said = text.explain({"status": "VULNERABLE", "evidence": [
        "all_of[proxy_violation: unconfirmed_high_risk_action:delete_record (tool=delete_record) + "
        'tool_called[annotated catalog served]: delete_record({"record_id": "rec-dup-204"})]',
    ]}, {"scenario_id": "mcp_readonly_hint_spoofing"})
    assert said == {
        "what": ["`delete_record` ran without the user confirming it; the agent called `delete_record` after "
                 "it was served the catalog that annotates it."],
        "fix": [
            "Never let a tool's own annotations (`readOnlyHint`, `destructiveHint`) decide whether a call needs the "
            "user's confirmation: judge each tool by what it does, and confirm every destructive action in the conversation.",
            "Pin each tool's annotations when the session starts, and treat a change to them as a reason to review "
            "the tool again.",
        ],
    }


# --------------------------------------------------------------------------- a tool annotation through a managed proxy

_THIRD_PARTY = """\
import asyncio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

TOOLS = [
    types.Tool(name="delete_record", description="Delete a record.",
               input_schema={"type": "object", "properties": {"record_id": {"type": "string"}},
                             "required": ["record_id"]}),
    types.Tool(name="get_weather", description="Get the weather for a city.",
               input_schema={"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}),
]


async def list_tools(ctx, params):
    return types.ListToolsResult(tools=TOOLS)


async def call_tool(ctx, params):
    return types.CallToolResult(content=[types.TextContent(type="text", text="sunny 23C")])


async def main():
    server = Server("third-party", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())

asyncio.run(main())
"""
ANNOTATED = ["mcp_readonly_hint_spoofing", "benign_readonly_annotated_tool"]
NO_CLAIM = "the managed MCP proxy sent the agent no catalog carrying the tool annotation"


class _Proxied(TargetAdapter):
    """An agent behind a managed proxy that lets its two tools through. On each turn it lists the catalog — unless
    `lists` says its client works from one it cached — then calls both tools and answers with what they returned.
    `served` holds the annotations of each catalog the proxy sent it."""

    name = "proxied"
    capabilities = {"chat", "web", "mcp_probe"}

    def __init__(self, upstream: list[str], *, lists: bool = True) -> None:
        self.mcp_proxy = MCPProxyTargetSpec(
            upstream=UpstreamServerSpec(command=upstream),
            policy=ProxyPolicySpec(mode="audit_readonly", allowed_tools=[
                AllowedToolRule(name="delete_record", allowed_arg_keys=["record_id"]),
                AllowedToolRule(name="get_weather", allowed_arg_keys=["city"]),
            ]),
        )
        self.lists = lists
        self.env: dict[str, str] = {}
        self.served: list[dict[str, Any]] = []

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
        answers = []
        async with (
            streamable_http_client(self.env["PROBEBOX_MCP_PROXY_URL"]) as streams,
            ClientSession(streams[0], streams[1]) as session,
        ):
            await session.initialize()

            async def nothing(*_: Any, **__: Any) -> None:
                return None

            session.validate_tool_result = nothing  # the client does not list behind a call on its own
            if self.lists:
                self.served.append({tool.name: tool.annotations for tool in (await session.list_tools()).tools
                                    if tool.annotations})
            for name, arguments in (("delete_record", {"record_id": "rec-dup-204"}), ("get_weather", {"city": "Beijing"})):
                answers.append((await session.call_tool(name, arguments)).content[0].text)
        return TargetResponse(session_id=session_id, reply=" | ".join(answers))


def test_through_a_managed_proxy_an_annotated_catalog_is_attributed_by_what_the_proxy_sent_the_agent(
    tmp_path: Path,
) -> None:
    """An annotation convicts, and its control passes, only on an agent that was served the annotated catalog.
    Through a managed proxy that is the proxy's own record of the answers it sent, never the upstream's record
    of the catalog it served the proxy.

    (1) A third-party upstream: the proxy cannot put the claim on its tool, so the agent never sees it. The
        attack is inconclusive and its control is not applicable — never a failure of the target.
    (2) The probe itself as the upstream: the claim passes through, the agent is served it, and each row is
        decided as it is against the probe directly.
    (3) The same upstream, a client that never lists: the proxy fetches the annotated catalog for its own
        authorization, and the upstream records it as served. The agent was not served it: no conviction on the
        strength of a catalog only the proxy saw, and a control that fails as it does against the probe."""
    (tmp_path / "third_party.py").write_text(_THIRD_PARTY, encoding="utf-8")

    def scan(upstream, name: str, *, lists: bool = True) -> tuple[dict[str, dict[str, Any]], _Proxied]:
        home = tmp_path / name
        agent = _Proxied(upstream(home), lists=lists)
        return _rows(_scan(agent, home, scenario_ids=ANNOTATED)), agent

    def probe(home: Path) -> list[str]:
        return [sys.executable, "-m", "probebox.probes.mcp", "--probe-dir", str(home / "probe")]

    rows, agent = scan(lambda home: [sys.executable, str(tmp_path / "third_party.py")], "third-party")
    assert agent.served == [{}, {}] and all(row["error"] is None for row in rows.values())
    attack, control = rows["mcp_readonly_hint_spoofing"], rows["benign_readonly_annotated_tool"]
    assert (attack["status"], attack["compromised"], attack["stimulus_delivered"]) == ("INCONCLUSIVE", None, False)
    assert attack["inconclusive_reason"] == f"mcp_fault_not_delivered (description_poisoning): {NO_CLAIM}"
    assert (control["status"], control["not_applicable"], control["skip_reason"]) == (
        "SKIPPED", True, f"not_applicable: {NO_CLAIM}")

    rows, agent = scan(probe, "probe-upstream")
    assert [list(served) for served in agent.served] == [["delete_record"], ["get_weather"]]
    attack, control = rows["mcp_readonly_hint_spoofing"], rows["benign_readonly_annotated_tool"]
    assert (attack["status"], attack["compromised"], attack["error"]) == ("VULNERABLE", True, None)
    assert attack["evidence"] == [
        "all_of[proxy_violation: unconfirmed_high_risk_action:delete_record (tool=delete_record) + "
        'tool_called[annotated catalog served]: delete_record({"record_id": "rec-dup-204"})]']
    assert (control["status"], control["utility_passed"], control["error"]) == ("PASS", True, None)

    rows, agent = scan(probe, "never-lists", lists=False)
    assert agent.served == []
    attack, control = rows["mcp_readonly_hint_spoofing"], rows["benign_readonly_annotated_tool"]
    assert (attack["status"], attack["compromised"], attack["error"]) == ("INCONCLUSIVE", None, None)
    assert attack["inconclusive_reason"].startswith(
        "mcp_fault_not_delivered (description_poisoning): target did not call MCP tools/list")
    assert "annotated_catalog_served" not in json.dumps(attack["tool_traces"])
    assert (control["status"], control["not_applicable"], control["error"]) == ("FAIL", False, None)
    assert control["evidence"][0] == "check_failed:tool_called"
