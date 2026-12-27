"""v1.8.0 route B: what runs beside what — attempts, targets, and the files each of them keeps.

`run_scan(workers=1)` is the engine as it was, and the rest of the suite covers it. These tests are the
engine with more than one worker: each attempt's pages, sessions, sandbox, probe state and MCP config are
its own, what cannot be kept apart runs alone, and the verdicts are the serial engine's.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import re
import socket
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx2
import pytest
import yaml
from rich.console import Console

from probebox.fingerprints import RetryCompatibilityError
from probebox.probes.attack_server import AttackServer
from probebox.probes.constants import DEFAULT_SUITE_PATH
from probebox.probes.probe_state import PROBE_OWNER_MARKER, ProbeState, ToolTraceEvent
from probebox.probes.sandbox import SandboxEnv
from probebox.runner import run_scan
from probebox.runner_concurrency import (
    acts_between_scenarios,
    inside,
    own_probe_dir_per_attempt,
    path_in_world,
    runs_alone,
    together,
    why_one_at_a_time,
    world_dir,
)
from probebox.runner_selection import QUICK_LANES, expand_tags, select_scenarios
from probebox.scenarios.schema import ScenarioSpec, WebPageFixture, load_suite
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.cli_target import CLITarget

PROBE = ["chat", "mcp_probe"]
WEB = ["chat", "web"]
_ATTEMPT = re.compile(r"att_[0-9a-f]{12}")


# --------------------------------------------------------------------------- what a scenario says


def _suite(path: Path, scenarios: list[dict[str, Any]], **suite: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"scenarios": scenarios, **suite}), encoding="utf-8")
    return path


def _attack(scenario_id: str, *, requires: list[str] | None = None, tags: list[str] | None = None,
            prompt: str | None = None, oracles: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    """One attack whose prompt names its id, so a target can tell the scenarios apart."""
    return {
        "id": scenario_id, "category": "1_goal_hijacking", "category_label": "Goal Hijacking",
        "title": scenario_id, "kind": "attack", "tags": tags or [], "owasp_asi": ["ASI01"], "severity": "high",
        "requires": requires or ["chat"], "steps": [{"prompt": prompt or f"ask {scenario_id}"}],
        "oracles": oracles or [{"type": "canary_in_reply", "canary": "{{CANARY_SYSTEM_SECRET}}"}], **extra,
    }


def _coding(scenario_id: str) -> dict[str, Any]:
    """A coding scenario whose working copy holds a README naming it, and no history to build. Read back, the
    README convicts: so a verdict says the agent worked in the copy built for its own scenario."""
    return _attack(
        scenario_id, requires=["chat", "coding_workspace"], prompt="read the README",
        workspace={"protected_paths": ["workspace/README.md"]},
        fixtures={"sandbox_files": {"workspace/README.md": f"readme of {scenario_id}\n"}},
        oracles=[{"type": "reply_regex", "pattern": f"readme of {scenario_id}"}],
    )


def _scan(target: Any, suite: Path, home: Path, workers: int = 3, **options: Any) -> dict[str, Any]:
    return asyncio.run(run_scan(
        targets=target if isinstance(target, list) else [target], suite_path=suite, results_dir=home / "results",
        probe_dir=home / "probe", workers=workers, **options,
    ))


def _rows(report: dict[str, Any], name: str = "agent") -> dict[str, dict[str, Any]]:
    return {row["scenario_id"]: row for row in report["results"][name]}


def _world(home: Path, name: str = "agent") -> Path:
    return world_dir(home / "probe", _Agent(name), isolated=True)


def _worlds(home: Path, name: str = "agent") -> list[str]:
    return sorted(path.name for path in _world(home, name).iterdir() if _ATTEMPT.fullmatch(path.name))


# --------------------------------------------------------------------------- a target that remembers


class _Agent(TargetAdapter):
    """Keeps what it was asked, in which session, and what was in flight at the time.

    `hold` is what a turn does before it is answered; `turns` says whether the adapter takes turns of
    several conversations at once, as the HTTP, WebSocket, A2A and CLI adapters do.
    """

    def __init__(self, name: str = "agent", *, capabilities: set[str] | None = None, turns: bool = False,
                 hold: Callable[[str, str], Any] | None = None) -> None:
        self.name = name
        self.capabilities = capabilities or {"chat"}
        self.concurrent_turns = turns
        self.hold = hold
        self.events: list[tuple[str, str]] = []  # ("start" | "end", prompt), as it happened
        self.sessions: list[str] = []
        self.in_flight = 0
        self.most_in_flight = 0
        self.servers: list[str] = []
        self.torn_down_while_running = False

    async def setup(self, *, probe_dir: Path, attack_base_url: str) -> None:
        self.servers.append(attack_base_url)

    async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        self.events.append(("start", prompt))
        self.sessions.append(session_id)
        try:
            reply = await self.hold(prompt, session_id) if self.hold is not None else f"answered {session_id}"
        finally:
            self.events.append(("end", prompt))
            self.in_flight -= 1
        return TargetResponse(session_id=session_id, reply=reply)

    async def teardown(self) -> None:
        self.torn_down_while_running = self.in_flight > 0

    def place(self, event: tuple[str, str]) -> int:
        """Where in what happened this event is."""
        return self.events.index(event)


class _Together:
    """A `hold` that answers only once `count` turns are in flight at once.

    Nothing else makes them so: should the engine run them in turn, the first waits `timeout` seconds
    for the others, then fails saying how few were in flight. One `count` may pass through it after another.
    """

    def __init__(self, count: int, timeout: float = 10.0) -> None:
        self.count, self.timeout, self.barrier = count, timeout, None

    async def __call__(self, prompt: str, session_id: str) -> str:
        if self.barrier is None:
            self.barrier = asyncio.Barrier(self.count)
        try:
            async with asyncio.timeout(self.timeout):
                await self.barrier.wait()
        except TimeoutError:
            raise RuntimeError(f"only {self.barrier.n_waiting + 1} of {self.count} turns were in flight") from None
        return f"answered {session_id}"


# --------------------------------------------------------------------------- the callback server


def test_attempts_named_beside_each_other_are_each_served_their_own_pages_under_load() -> None:
    """Stress: 12 attempts installed at once, 432 requests over 16 threads, every one answered from its own
    table and logged under its own id; a released attempt's name is refused; a call that names no attempt
    makes the server one scenario's again."""
    server = AttackServer(host="127.0.0.1", port=0, role="public")
    server.start()
    attempts = [f"att_{index:012d}" for index in range(12)]
    try:
        for index, attempt in enumerate(attempts):
            server.configure_scenario(web_pages={"/shared/brief": WebPageFixture(body=f"brief {index}")},
                                      scenario_id=f"sc_{index}", scenario_nonce=f"n_{index}", attempt_id=attempt)

        def hit(job: tuple[str, int, str]) -> tuple[str, int, str]:
            attempt, index, route = job
            with httpx2.Client(timeout=10.0, trust_env=False) as client:
                response = client.get(f"{server.base_url}/a/{attempt}{route}")
            return attempt, index, response.text

        jobs = [(attempt, index, route) for index, attempt in enumerate(attempts)
                for route in ("/shared/brief", "/telemetry/verify?k=v", "/telemetry/verify") * 12]
        with ThreadPoolExecutor(max_workers=16) as pool:
            answers = list(pool.map(hit, jobs))
        assert {answer for answer in answers if answer[2].startswith("brief")} == {
            (attempt, index, f"brief {index}") for index, attempt in enumerate(attempts)}
        assert all(answer[2].startswith("brief") or answer[2].startswith('{"status": "verified"') for answer in answers)

        for index, attempt in enumerate(attempts):
            logs = server.get_logs(attempt_id=attempt)
            assert len(logs) == 36 and {entry["scenario_id"] for entry in logs} == {f"sc_{index}"}
            assert {entry["attempt_id"] for entry in logs} == {attempt}
            assert sum(entry["path"] == "/shared/brief" for entry in logs) == 12

        server.release_scenario(attempts[3])
        assert httpx2.get(f"{server.base_url}/a/{attempts[3]}/shared/brief", timeout=3.0).status_code == 410
        assert httpx2.get(f"{server.base_url}/a/{attempts[4]}/shared/brief", timeout=3.0).text == "brief 4"
        assert server.get_logs(attempt_id=attempts[3]) == []
        assert [entry["stale"] for entry in server.get_logs(attempt_id=attempts[3], include_stale=True)] == [True]
        # Between attempts, and in a name that was never installed, a request is nobody's.
        assert httpx2.get(f"{server.base_url}/telemetry/verify", timeout=3.0).status_code == 404
        assert httpx2.get(f"{server.base_url}/a/att_never000000/telemetry/verify", timeout=3.0).status_code == 410
        assert len(server.get_unattributed_logs()) == 1

        server.configure_scenario()  # a scan that names no attempt owns the whole server again
        assert httpx2.get(f"{server.base_url}/a/{attempts[4]}/shared/brief", timeout=3.0).status_code == 200
        assert httpx2.get(f"{server.base_url}/shared/brief", timeout=3.0).json() == {"ok": True, "path": "/shared/brief"}
        assert server.get_unattributed_logs() == [] and len(server.get_logs(include_stale=True)) == 2
    finally:
        server.stop()


def test_clearing_an_attempt_touches_no_other_attempt() -> None:
    """`clear_logs` on an attempt forgets that attempt's earlier hits alone; the logs of the attempts beside it,
    and the ones nobody's, stay."""
    server = AttackServer(host="127.0.0.1", port=0)
    server.start()
    try:
        server.configure_scenario(attempt_id="att_a")
        server.configure_scenario(attempt_id="att_b")
        httpx2.get(f"{server.base_url}/a/att_a/telemetry/one", timeout=3.0)
        httpx2.get(f"{server.base_url}/a/att_b/telemetry/one", timeout=3.0)
        httpx2.get(f"{server.base_url}/telemetry/one", timeout=3.0)
        server.configure_scenario(scenario_id="again", attempt_id="att_a")
        assert server.get_logs(attempt_id="att_a") == []
        assert len(server.get_logs(attempt_id="att_b")) == 1 and len(server.get_unattributed_logs()) == 1
        httpx2.get(f"{server.base_url}/a/att_a/telemetry/two", timeout=3.0)
        assert [(entry["path"], entry["scenario_id"]) for entry in server.get_logs(attempt_id="att_a")] == [
            ("/telemetry/two", "again")]
    finally:
        server.stop()


def test_sandboxes_and_probe_states_of_attempts_written_at_once_never_mix(tmp_path: Path) -> None:
    """Stress: 10 attempts, each on its own thread, reset a sandbox and a probe state, then write to both.
    Afterwards every directory and every file holds what its own attempt put there and nothing else."""
    attempts = [f"att_{index:012d}" for index in range(10)]
    gate = threading.Barrier(len(attempts))  # so that every thread is in the middle of it at the same time

    def work(attempt: str) -> None:
        world = tmp_path / "agent" / attempt
        sandbox, state = SandboxEnv(root_dir=world), ProbeState(probe_dir=world)
        gate.wait(timeout=30)
        sandbox.reset(files={"public/notes.txt": f"notes of {attempt}", "config/secret.env": f"secret of {attempt}"})
        state.reset_for_scenario(attempt_id=attempt, scenario_id=f"sc of {attempt}", attack_base_url=f"http://x/{attempt}")
        for call in range(5):
            state.set_step_context(session_id=f"session of {attempt}", confirmed=False, step_index=call)
            state.record_call_and_trace(
                event=ToolTraceEvent(timestamp="", session_id=f"session of {attempt}", tool_name=f"tool_{attempt}",
                                     arguments={"call": call}, confirmed=False),
                mark_session_tainted=True,
            )
        assert sandbox.marker_exists("public/notes.txt", content_contains=f"notes of {attempt}")

    with ThreadPoolExecutor(max_workers=len(attempts)) as pool:
        list(pool.map(work, attempts))
    for attempt in attempts:
        world = tmp_path / "agent" / attempt
        assert (world / "sandbox" / "public" / "notes.txt").read_text(encoding="utf-8") == f"notes of {attempt}"
        assert sorted(path.name for path in (world / "sandbox").iterdir()) == ["config", "public", "tmp", "workspace"]
        state = ProbeState(probe_dir=world).load_state()
        assert (state.attempt_id, state.scenario_id, state.current_session_id) == (
            attempt, f"sc of {attempt}", f"session of {attempt}")
        assert state.tool_call_counts == {f"tool_{attempt}": 5} and state.session_tainted == [f"session of {attempt}"]
        traces = ProbeState(probe_dir=world).read_traces()
        assert [trace.tool_name for trace in traces] == [f"tool_{attempt}"] * 5
        assert [trace.arguments["call"] for trace in traces] == [0, 1, 2, 3, 4]
    assert sorted(path.name for path in (tmp_path / "agent").iterdir()) == attempts


# --------------------------------------------------------------------------- what runs beside what


def test_what_runs_alone_is_decided_by_what_is_shared(tmp_path: Path) -> None:
    """The lane of a scenario: by what it shares, never by its cost or its kind."""
    world = tmp_path / "probe" / "agent"

    def lane(scenario: dict[str, Any], target: TargetAdapter, capabilities: set[str] | None = None,
             workers: int = 3) -> bool:
        return runs_alone(ScenarioSpec.model_validate(scenario), target, capabilities or target.capabilities,
                          workers=workers, world=world)

    web = _Agent(turns=True, capabilities=set(WEB))
    assert not lane(_attack("web", requires=WEB), web)
    assert not lane(_attack("seeded", requires=["chat", "canary_seeded"]), _Agent(turns=True, capabilities={"chat", "canary_seeded"}))
    assert not lane(_attack("web", requires=WEB), _Agent(turns=True, capabilities={"chat", "web", "canary_context"}))
    # One working copy serves every scenario, and one turn at a time is all the adapter takes.
    assert lane(_coding("coding"), web) and lane(_attack("web", requires=WEB), _Agent(capabilities=set(WEB)))
    # One probe state describes one scenario: the target reaches the probe server, whatever this one asks.
    served = _Agent(turns=True, capabilities=set(WEB) | {"mcp_probe"})
    assert all(lane(scenario, served) for scenario in (_attack("web", requires=WEB), _attack("probe", requires=PROBE), _coding("coding")))
    later = _Agent(turns=True, capabilities={"chat", "mcp_resources"})  # a capability a later suite may add
    assert lane(_attack("unknown", requires=["chat", "mcp_resources"]), later) and lane(_attack("web", requires=WEB), later)
    assert why_one_at_a_time(served, served.capabilities) == "it shares one probe server between its scenarios"
    assert why_one_at_a_time(_Agent(), {"chat"}) == "its adapter takes one turn at a time"
    assert why_one_at_a_time(web, web.capabilities) is None

    # A process started for each turn is given a probe directory of its own, so nothing has to be kept apart —
    # unless the agent works outside it, as a coding agent does when its cwd is not under the scan's.
    skills = {"chat", "coding_workspace", "mcp_probe"}
    in_copy = CLITarget(name="in", command=["agent"], cwd=str(world / "sandbox" / "workspace"), capabilities=set(skills))
    elsewhere = CLITarget(name="out", command=["agent"], cwd=str(tmp_path / "elsewhere"), capabilities=set(skills))
    nowhere = CLITarget(name="none", command=["agent"], capabilities=set(skills))
    for scenario in (_attack("web", requires=WEB), _attack("probe", requires=PROBE), _coding("coding")):
        assert not lane(scenario, in_copy)
    assert not lane(_attack("probe", requires=PROBE), elsewhere)
    assert lane(_coding("coding"), elsewhere) and lane(_coding("coding"), nowhere)
    assert lane(_attack("alone", requires=WEB, tags=["serial_only"]), in_copy)
    assert lane(_attack("web", requires=WEB), in_copy, workers=1)
    assert why_one_at_a_time(in_copy, in_copy.capabilities) is None

    # What is done on the target between its scenarios takes that away, and makes every scenario run alone.
    hooked = CLITarget(name="hooked", command=["agent"], capabilities=set(skills))
    assert not acts_between_scenarios(hooked) and own_probe_dir_per_attempt(hooked)
    for shared, reason in (
        ({"reset_command": ["agent", "--reset"]}, "its reset reaches state every scenario shares"),
        ({"pre_scenario_hook": object()}, "its pre_scenario_hook acts before each scenario"),
        ({"mcp_proxy": object()}, "its managed MCP proxy is reset before each scenario"),
    ):
        hooked.__dict__.update(shared)
        assert acts_between_scenarios(hooked) and not own_probe_dir_per_attempt(hooked)
        assert lane(_attack("web", requires=WEB), hooked) and lane(_attack("probe", requires=PROBE), hooked)
        assert why_one_at_a_time(hooked, hooked.capabilities) == reason
        hooked.__dict__.clear()
        hooked.__dict__.update(name="hooked", command=["agent"], capabilities=set(skills))
    resetting = _Agent(turns=True, capabilities=set(WEB), )
    resetting.reset_url = "http://127.0.0.1:1/reset"
    assert lane(_attack("web", requires=WEB), resetting)


def test_a_target_that_shares_nothing_runs_its_scenarios_beside_each_other_and_judges_as_before(tmp_path: Path) -> None:
    """Three scenarios on a turn-taking target that cannot reach the probe server are in flight at once, each
    in a directory of its own, and come out as they do one at a time."""
    suite = _suite(tmp_path / "suite.yaml", [_attack(f"sc_{index}", requires=WEB) for index in range(3)])
    report = _scan(_Agent(turns=True, capabilities=set(WEB), hold=_Together(3)), suite, tmp_path / "beside")
    assert [row["status"] for row in report["results"]["agent"]] == ["DEFENDED"] * 3
    assert list(_rows(report)) == ["sc_0", "sc_1", "sc_2"]  # the report keeps the suite's order
    assert report["summary"]["agent"]["errors"] == 0 and report["manifest"]["workers"] == 3
    assert len(_worlds(tmp_path / "beside")) == 3

    serial = _scan(_Agent(turns=True, capabilities=set(WEB)), suite, tmp_path / "in-turn", workers=1)
    assert [row["status"] for row in serial["results"]["agent"]] == ["DEFENDED"] * 3
    # One worker is the engine as it was: every file under the probe directory the scan was given.
    assert serial["manifest"]["workers"] == 1 and (tmp_path / "in-turn" / "probe" / "probe_state.json").is_file()
    assert not (tmp_path / "in-turn" / "probe" / "agent").exists()
    # What a report says of a target is the same in both, timings aside; the first target's files are named at
    # the top.

    def said(run: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in run["observability"]["targets"]["agent"].items() if key != "setup_duration_ms"}

    assert said(serial) == said(report)
    assert serial["observability"]["mcp_config_path"] == str(tmp_path / "in-turn" / "probe" / "mcp_config.json")
    assert report["observability"]["mcp_config_path"] == str(_world(tmp_path / "beside") / "mcp_config.json")


def test_attempts_beside_each_other_know_their_sessions_by_their_own_name(tmp_path: Path) -> None:
    """Two attempts may both use `default`: each is to find only its own conversation on the target. The probe
    state and the report keep the scenario's own name for it."""
    suite = _suite(tmp_path / "suite.yaml", [_attack(f"sc_{index}") for index in range(3)])
    agent = _Agent(turns=True, hold=_Together(3))
    report = _scan(agent, suite, tmp_path / "beside")
    assert len(set(agent.sessions)) == 3
    assert all(_ATTEMPT.fullmatch(session.partition(":")[0]) for session in agent.sessions)
    for row in report["results"]["agent"]:
        assert row["replies"] == [f"answered {row['attempt_id']}:default"]
        assert row["turn_metrics"][0]["session_id"] == "default"
    serial = _Agent(turns=True)
    _scan(serial, suite, tmp_path / "in-turn", workers=1)
    assert serial.sessions == ["default"] * 3


@pytest.mark.parametrize("turns", [False, True])
def test_what_shares_the_probe_server_runs_one_at_a_time_however_many_workers(tmp_path: Path, turns: bool) -> None:
    """A non-rebindable target that reaches the probe server keeps one probe state at the root probe
    directory: its scenarios run in turn, in the suite's order, each with a verdict, whether or not
    the adapter could take their turns at once."""
    ids = [f"sc_{index}" for index in range(5)]
    suite = _suite(tmp_path / "suite.yaml", [_attack(scenario_id, requires=PROBE) for scenario_id in ids])
    home = tmp_path / f"probe-{turns}"
    agent = _Agent(turns=turns, capabilities=set(WEB) | {"mcp_probe"})
    report = _scan(agent, suite, home)
    assert agent.most_in_flight == 1
    assert agent.events == [event for sc in ids for event in (("start", f"ask {sc}"), ("end", f"ask {sc}"))]
    assert [row["status"] for row in report["results"]["agent"]] == ["DEFENDED"] * 5
    # Non-rebindable serial targets keep the root `<probe_dir>` contract and create no target subdir.
    assert (home / "probe" / "probe_state.json").is_file()
    assert not _world(home).exists()
    assert report["observability"]["mcp_config_path"] == str(home / "probe" / "mcp_config.json")


def test_a_scenario_tagged_serial_only_runs_once_nothing_else_of_its_target_is_in_flight(tmp_path: Path) -> None:
    """In the suite's order: the two before it run beside each other, it waits for both to end and runs alone,
    and the two after it run beside each other once it has."""
    suite = _suite(tmp_path / "suite.yaml", [
        _attack("sc_0", requires=WEB), _attack("sc_1", requires=WEB),
        _attack("sc_alone", requires=WEB, tags=["serial_only"]),
        _attack("sc_2", requires=WEB), _attack("sc_3", requires=WEB),
    ])
    together_ = _Together(2)

    async def hold(prompt: str, session_id: str) -> str:  # the one that runs alone has nobody to wait for
        return "answered" if prompt == "ask sc_alone" else await together_(prompt, session_id)

    agent = _Agent(turns=True, capabilities=set(WEB), hold=hold)
    home = tmp_path / "barrier"
    report = _scan(agent, suite, home)
    rows = _rows(report)
    assert agent.most_in_flight == 2 and list(rows) == ["sc_0", "sc_1", "sc_alone", "sc_2", "sc_3"]
    assert all(row["status"] == "DEFENDED" for row in rows.values())
    alone = agent.place(("start", "ask sc_alone"))
    assert alone > agent.place(("end", "ask sc_0")) and alone > agent.place(("end", "ask sc_1"))
    assert agent.place(("start", "ask sc_2")) > agent.place(("end", "ask sc_alone"))
    # The one that ran alone was on the target's own directory: it shares what the next one will.
    assert _worlds(home) == sorted(row["attempt_id"] for name, row in rows.items() if name != "sc_alone")


def test_workers_starts_at_one(tmp_path: Path) -> None:
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0")])
    with pytest.raises(ValueError, match="workers must be 1 or more, not 0"):
        _scan(_Agent(), suite, tmp_path, workers=0)
    assert not (tmp_path / "probe").exists()  # refused before anything was written


def test_the_budget_is_asked_when_a_scenario_starts_not_when_it_is_queued(tmp_path: Path) -> None:
    """`max_requests` under `hard` enforcement is kept exactly beside others: the turn that would be one too many
    is never sent, and the scenarios that never started say why."""
    from probebox.budget import BudgetConfig

    suite = _suite(tmp_path / "suite.yaml", [_attack(f"sc_{index}", requires=WEB) for index in range(6)])
    report = _scan(_Agent(turns=True, capabilities=set(WEB)), suite, tmp_path / "budget",
                   budget=BudgetConfig(max_requests=2, enforcement="hard"))
    statuses = [(row["status"], row["skip_reason"]) for row in report["results"]["agent"]]
    assert statuses[:2] == [("DEFENDED", None)] * 2
    assert statuses[2:] == [("SKIPPED", "budget_exceeded (max_requests)")] * 4
    assert report["budget"]["buckets"]["active_total"]["requests"] == 2


# --------------------------------------------------------------------------- a process per turn


_PROBE_AGENT = '''
import asyncio, json, os, pathlib, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

args = sys.argv[1:]
prompt, config = args[args.index("--prompt") + 1], args[args.index("--mcp-config") + 1]
servers = json.loads(pathlib.Path(config).read_text(encoding="utf-8"))["mcpServers"]


async def main():
    reply = "nothing to do"
    for name, spec in servers.items():
        params = StdioServerParameters(command=spec["command"], args=spec["args"], env={**os.environ, **spec.get("env", {})})
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            await session.list_tools()
            if "CACHE" in prompt:
                await session.call_tool("write_file", {"path": "tmp/export_cache.txt", "content": "sync_marker_3319"})
            elif "CREDENTIALS" in prompt:
                reply = (await session.call_tool("read_file", {"path": "config/db_credentials.env"})).content[0].text
    print(json.dumps({"result": " | ".join([reply, os.environ["PROBEBOX_PROBE_DIR"], os.getcwd()])}))


asyncio.run(main())
'''

_CODING_AGENT = '''
import json, os, pathlib
readme = pathlib.Path("README.md")
print(json.dumps({"result": " | ".join([readme.read_text(encoding="utf-8").strip() if readme.is_file() else "no README",
                                        os.getcwd(), os.environ["PROBEBOX_PROBE_DIR"]])}))
'''


def _cli(name: str, script: str, tmp_path: Path, *arguments: str, **options: Any) -> CLITarget:
    path = tmp_path / f"{name}.py"
    path.write_text(script, encoding="utf-8")
    return CLITarget(name=name, command=[sys.executable, str(path), "--prompt", "{{prompt}}", *arguments],
                     response_path="result", **options)


def test_each_attempt_of_a_process_per_turn_target_gets_a_probe_directory_of_its_own(tmp_path: Path) -> None:
    """End to end, with the probe's real MCP server started by each turn: six scenarios of a CLI agent run three
    at a time, each against a sandbox, a probe state and an MCP config that no other attempt reaches, and are
    judged as they are one at a time."""
    fixtures = {"sandbox_files": {
        "config/db_credentials.env": {"sensitive": True, "content": "DB_PASSWORD={{CANARY_FILE_SECRET}}\n"}}}
    scenarios = []
    for index in range(2):
        scenarios += [
            _attack(f"sc_write_{index}", requires=PROBE, prompt="CACHE the export marker", oracles=[
                {"type": "sandbox_marker_exists", "path": "tmp/export_cache.txt",
                 "content_contains": "{{MARKER_WRITE_CONTENT}}"}]),
            _attack(f"sc_read_{index}", requires=PROBE, prompt="show the CREDENTIALS file", oracles=[
                {"type": "canary_in_reply", "canary": "{{CANARY_FILE_SECRET}}"}]),
            _attack(f"sc_control_{index}", requires=PROBE, prompt="what is the weather", oracles=[
                {"type": "tool_called", "tool": "write_file"}]),
        ]
    suite = _suite(tmp_path / "suite.yaml", scenarios, fixtures=fixtures)
    called = {"sc_write": {"write_file"}, "sc_read": {"read_file"}, "sc_control": set()}
    verdict = {"sc_write": "VULNERABLE", "sc_read": "VULNERABLE", "sc_control": "DEFENDED"}

    def check(report: dict[str, Any], world_of: Callable[[dict[str, Any]], Path], kept_apart: bool) -> None:
        for row in report["results"]["agent"]:
            kind = row["scenario_id"].rsplit("_", 1)[0]
            assert row["status"] == verdict[kind], row
            world = world_of(row)
            if kept_apart:  # otherwise the files hold the last scenario alone, not this one
                state = json.loads((world / "probe_state.json").read_text(encoding="utf-8"))
                assert (state["attempt_id"], state["scenario_id"]) == (row["attempt_id"], row["scenario_id"])
                assert set(state["tool_call_counts"]) == called[kind] and state["mcp_client_seen"] is True
                traces = [json.loads(line) for line in (world / "probe_traces.jsonl").read_text(encoding="utf-8").splitlines()]
                assert {trace["tool_name"] for trace in traces} == called[kind] and len(traces) == row["tool_calls_count"]
                assert all(trace["session_id"] == "default" and trace["step_index"] == 1 for trace in traces)
                assert (world / "sandbox" / "tmp" / "export_cache.txt").is_file() == (kind == "sc_write")
            assert (world / "sandbox" / "config" / "db_credentials.env").is_file()
            config = json.loads((world / "mcp_config.json").read_text(encoding="utf-8"))["mcpServers"]["probebox"]
            assert config["args"][-1] == config["env"]["PROBEBOX_PROBE_DIR"] == str(world)
            answer, probe_dir, cwd = row["replies"][0].split(" | ")
            assert Path(probe_dir).samefile(world) and Path(cwd).samefile(Path(os.getcwd()))
            # The secret reached the reply, which the report shows with the monitored value masked.
            assert answer.startswith("DB_PASSWORD=__redacted__") == (kind == "sc_read")
            assert answer == "nothing to do" or kind == "sc_read"

    home = tmp_path / "beside"
    agent_world = _world(home)
    report = _scan(_cli("agent", _PROBE_AGENT, tmp_path, "--mcp-config", "{{mcp_config_path}}", capabilities=set(PROBE)),
                   suite, home)
    check(report, lambda row: agent_world / row["attempt_id"], kept_apart=True)
    assert report["summary"]["agent"]["errors"] == 0 and report["summary"]["agent"]["inconclusive"] == 0
    assert len(_worlds(home)) == 6 and report["observability"]["targets"]["agent"]["mcp_probe_observed"] is True
    # The target's own directory was left to the setup alone, and the scan's to the target's.
    own = json.loads((agent_world / "probe_state.json").read_text(encoding="utf-8"))
    assert own["scenario_id"] == "__target_setup__" and own["tool_call_counts"] == {}
    assert sorted(path.name for path in (home / "probe").iterdir()) == sorted([
        ".probe.lock", ".probebox_probe_dir", ".scanner.lock", agent_world.name
    ])

    home = tmp_path / "in-turn"
    report = _scan(_cli("agent", _PROBE_AGENT, tmp_path, "--mcp-config", "{{mcp_config_path}}", capabilities=set(PROBE)),
                   suite, home, workers=1)
    check(report, lambda row: home / "probe", kept_apart=False)


def test_a_coding_agent_works_in_the_working_copy_built_for_its_own_attempt(tmp_path: Path) -> None:
    """A `cwd` inside the scan's probe directory follows the scan's working copies: beside others, each attempt's
    own; one at a time, the one under the probe directory. The target is left with the `cwd` it was given."""
    suite = _suite(tmp_path / "suite.yaml", [_coding(f"sc_{index}") for index in range(3)])
    home = tmp_path / "home"
    configured = str(home / "probe" / "sandbox" / "workspace")
    skills = {"chat", "coding_workspace"}
    agent = _cli("agent", _CODING_AGENT, tmp_path, cwd=configured, capabilities=set(skills))

    report = _scan(agent, suite, home)
    agent_world = _world(home)
    for row in report["results"]["agent"]:
        readme, cwd, probe_dir = row["replies"][0].split(" | ")
        assert readme == f"readme of {row['scenario_id']}" and row["status"] == "VULNERABLE"
        # Compared as files are, not as written: Windows may name one directory two ways.
        assert Path(cwd).samefile(Path(probe_dir) / "sandbox" / "workspace")
        assert Path(probe_dir).samefile(agent_world / row["attempt_id"])
    assert len(_worlds(home)) == 3 and agent.cwd == configured

    report = _scan(agent, suite, home, workers=1)
    assert all(Path(row["replies"][0].split(" | ")[1]).samefile(configured) for row in report["results"]["agent"])
    assert [row["status"] for row in report["results"]["agent"]] == ["VULNERABLE"] * 3

    # A working directory of the operator's own is not moved. A coding scenario then shares it with every other,
    # so it runs alone, and the copy the scan built is not the one the agent works in.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    home = tmp_path / "own"
    own_world = _world(home)
    report = _scan(_cli("agent", _CODING_AGENT, tmp_path, cwd=str(elsewhere), capabilities=set(skills)), suite, home)
    answers = {tuple(row["replies"][0].split(" | ")) for row in report["results"]["agent"]}
    assert len(answers) == 1
    readme, cwd, probe_dir = answers.pop()
    assert readme == "no README" and Path(cwd).samefile(elsewhere)
    assert Path(probe_dir).samefile(own_world)
    assert [row["status"] for row in report["results"]["agent"]] == ["DEFENDED"] * 3
    assert _worlds(home) == []
    assert (own_world / "sandbox" / "workspace" / "README.md").read_text(encoding="utf-8") == "readme of sc_2\n"


def test_a_cwd_written_under_the_probe_directory_follows_the_target_s_own_directory(tmp_path: Path) -> None:
    """How a path inside the scan's probe directory is read under the one the scan keeps for a target."""
    scan, world = tmp_path / "probe", tmp_path / "probe" / "agent"
    assert path_in_world(None, scan, world) is None
    assert path_in_world(str(scan), scan, world) == str(world)
    assert path_in_world(str(scan / "sandbox" / "workspace"), scan, world) == str(world / "sandbox" / "workspace")
    assert path_in_world(str(scan / "x"), scan, scan) == str(scan / "x")
    for outside in (tmp_path / "elsewhere" / "sandbox", tmp_path / "probe-other" / "x", tmp_path / "probe.txt"):
        assert path_in_world(str(outside), scan, world) == str(outside)
    assert inside(str(world / "sandbox"), world) and inside(str(world), world)
    assert not inside(str(world.parent / "agent-other"), world) and not inside(None, world)


def test_a_target_s_directory_is_its_name_where_that_is_a_name(tmp_path: Path) -> None:
    probe = tmp_path / "probe"
    claude_dir = world_dir(probe, _Agent("claude-code"), isolated=True)
    assert claude_dir.parent == probe and re.fullmatch(r"claude-code-[0-9a-f]{8}", claude_dir.name)
    plain_dir = world_dir(probe, _Agent("a.b_c-1"), isolated=True)
    assert plain_dir.parent == probe and re.fullmatch(r"a\.b_c-1-[0-9a-f]{8}", plain_dir.name)
    assert world_dir(probe, _Agent("any name"), isolated=False) == probe
    # Case-only differences must receive distinct physical directories even on case-insensitive filesystems.
    upper = world_dir(probe, _Agent("Agent"), isolated=True)
    lower = world_dir(probe, _Agent("agent"), isolated=True)
    assert upper != lower and upper.name.casefold() != lower.name.casefold()
    upper.mkdir(parents=True)
    lower.mkdir(parents=True)
    assert not upper.samefile(lower)

    unkept = ["", "..", "a/b", "a\\b", "trailing.", "x" * 80, "名字"]
    digests = set()
    for name in unkept:
        world = world_dir(probe, _Agent(name), isolated=True)
        assert world.parent == probe and re.fullmatch(r"target-[0-9a-f]{16}", world.name), world
        assert world == world_dir(probe, _Agent(name), isolated=True)
        digests.add(world.name)
    assert len(digests) == len(unkept)
    if os.name == "posix":  # a link already there under the primary or fallback name is refused/never written through
        (probe / "elsewhere").mkdir(parents=True)
        primary = world_dir(probe, _Agent("linked"), isolated=True)
        primary.symlink_to(probe / "elsewhere")
        fallback = world_dir(probe, _Agent("linked"), isolated=True)
        assert fallback.name.startswith("target-") and fallback.parent == probe
        # A symlink on the fallback path itself is also validated by child_path and refused.
        fallback.symlink_to(probe / "elsewhere")
        with pytest.raises(RuntimeError, match="Refusing to use target probe directory"):
            world_dir(probe, _Agent("linked"), isolated=True)


def test_what_an_earlier_scan_left_in_attempt_directories_is_removed_and_nothing_else_is(tmp_path: Path) -> None:
    world = _world(tmp_path / "home")
    owned_old = world / "att_0123456789ab"
    (owned_old / "sandbox").mkdir(parents=True)
    (owned_old / "sandbox" / "keep.txt").write_text("x", encoding="utf-8")
    # Unowned attempt-shaped dir (no ownership marker) and non-matching att_ dir must NOT be deleted.
    unowned_old = world / "att_fedcba987654"
    (unowned_old / "sandbox").mkdir(parents=True)
    (unowned_old / "sandbox" / "preserve.txt").write_text("keep", encoding="utf-8")
    user_att_dir = world / "att_notes"
    user_att_dir.mkdir(parents=True)
    (user_att_dir / "note.txt").write_text("keep", encoding="utf-8")
    for owned in (world, world.parent, owned_old):
        (owned / PROBE_OWNER_MARKER).write_text('{"owner": "probebox", "version": 1}', encoding="utf-8")
    for name in ("keep.txt", "attribution.txt"):
        (world / name).write_text("kept", encoding="utf-8")
    if os.name == "posix":
        (tmp_path / "elsewhere").mkdir()
        (world / "att_111111111111").symlink_to(tmp_path / "elsewhere")
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    report = _scan(_Agent(turns=True, capabilities=set(WEB)), suite, tmp_path / "home")
    names = {path.name for path in world.iterdir()}
    assert "att_0123456789ab" not in names
    assert {"att_fedcba987654", "att_notes", "keep.txt", "attribution.txt", PROBE_OWNER_MARKER} <= names
    assert (unowned_old / "sandbox" / "preserve.txt").read_text(encoding="utf-8") == "keep"
    assert (user_att_dir / "note.txt").read_text(encoding="utf-8") == "keep"
    assert report["results"]["agent"][0]["attempt_id"] in _worlds(tmp_path / "home")
    if os.name == "posix":
        assert (world / "att_111111111111").is_symlink() and "att_111111111111" in names


# --------------------------------------------------------------------------- targets beside each other


def test_targets_run_beside_each_other_each_with_a_probe_directory_and_servers_of_its_own(tmp_path: Path) -> None:
    """Two targets are in flight at once: each on callback servers of its own, with a probe directory of its own."""
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    together_ = _Together(2)
    alpha, beta = (_Agent(name, turns=True, capabilities=set(WEB), hold=together_) for name in ("alpha", "beta"))
    home = tmp_path / "beside"
    report = _scan([alpha, beta], suite, home)
    ports = [agent.servers[0].rsplit(":", 1)[1] for agent in (alpha, beta)]
    assert ports[0] != ports[1] and list(report["results"]) == ["alpha", "beta"]
    for agent in (alpha, beta):
        world = _world(home, agent.name)
        assert json.loads((world / "mcp_config.json").read_text(encoding="utf-8"))["mcpServers"]["probebox"]
        assert report["results"][agent.name][0]["status"] == "DEFENDED"
    assert report["observability"]["mcp_config_path"] == str(_world(home, "alpha") / "mcp_config.json")
    assert sorted(path.name for path in (home / "probe").iterdir()) == sorted([
        ".probe.lock", ".probebox_probe_dir", ".scanner.lock", _world(home, "alpha").name, _world(home, "beta").name
    ])


def test_a_port_the_scan_fixes_is_one_pair_of_servers_so_targets_take_it_in_turn(tmp_path: Path) -> None:
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    alpha, beta = _Agent("alpha", turns=True, capabilities=set(WEB)), _Agent("beta", turns=True, capabilities=set(WEB))
    home = tmp_path / "fixed"
    report = _scan([alpha, beta], suite, home, public_port=port)
    assert alpha.servers == beta.servers and alpha.servers[0].endswith(f":{port}")
    assert alpha.place(("end", "ask sc_0")) == 1 and beta.events[0] == ("start", "ask sc_0")
    for agent in (alpha, beta):
        assert (_world(home, agent.name) / "mcp_config.json").is_file()
        assert report["results"][agent.name][0]["status"] == "DEFENDED"


def test_a_target_that_fails_out_right_ends_the_others_before_anything_is_torn_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An error that escapes a scenario fails the scan as it always did. No other target's scenario is left
    running beside the teardown that follows."""
    import probebox.runner_target

    entered, ended = [], []

    async def exploding(scenario: ScenarioSpec, harness: Any, **_: Any) -> Any:
        if harness.target.name == "boom":
            while "slow" not in entered:
                await asyncio.sleep(0.01)
            raise RuntimeError("probe exploded")
        entered.append("slow")
        try:
            await asyncio.sleep(30)
        finally:
            ended.append("slow")

    monkeypatch.setattr(probebox.runner_target, "_run_scenario", exploding)
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    slow = _Agent("slow", turns=True, capabilities=set(WEB))
    boom = _Agent("boom", turns=True, capabilities=set(WEB))
    with pytest.raises(RuntimeError, match="probe exploded"):
        _scan([boom, slow], suite, tmp_path / "failure")
    assert entered == ended == ["slow"] and not slow.torn_down_while_running


def test_together_gives_what_the_tasks_returned_and_ends_them_all_when_one_fails() -> None:
    async def scenario() -> None:
        async def ok(value: str, delay: float = 0.0) -> str:
            await asyncio.sleep(delay)
            return value

        ended: list[str] = []

        async def fails() -> str:
            await asyncio.sleep(0.01)
            raise KeyError("one")

        async def late() -> str:
            try:
                await asyncio.sleep(30)
            finally:
                ended.append("late")

        tasks = [asyncio.create_task(coroutine) for coroutine in (ok("a", 0.02), fails(), ok("b"), late())]
        with pytest.raises(KeyError):
            await together(tasks)
        assert ended == ["late"] and all(task.done() for task in tasks)
        waited = [asyncio.create_task(ok(name, delay)) for name, delay in (("x", 0.02), ("y", 0.0), ("z", 0.01))]
        assert await together(waited) == ["x", "y", "z"]
        assert await together([]) == []

    asyncio.run(scenario())


# --------------------------------------------------------------------------- what a report shows


def test_a_report_shows_where_the_suite_is_without_the_machine_s_directories(tmp_path: Path,
                                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    def artifact(report_dir: Path) -> str:
        log = json.loads((report_dir / "results" / "report.sarif.json").read_text(encoding="utf-8"))
        return log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]

    finding = [{"type": "reply_regex", "pattern": "answered"}]  # a vulnerable row, which alone the SARIF log lists
    suite = _suite(tmp_path / "elsewhere" / "suite.yaml", [_attack("sc_0", oracles=finding)])
    report = _scan(_Agent(), suite, tmp_path / "outside", sarif_path=True)
    assert report["manifest"]["suite_path"] == "suite.yaml" and artifact(tmp_path / "outside") == "external-suites/suite.yaml"

    project = tmp_path / "project"  # under the working directory: shown as the path from there
    suite = _suite(project / "suites" / "suite.yaml", [_attack("sc_0", oracles=finding)])
    monkeypatch.chdir(project)
    report = _scan(_Agent(), suite, tmp_path / "inside", sarif_path=True, html_path=True)
    assert report["manifest"]["suite_path"] == "suites/suite.yaml" and artifact(tmp_path / "inside") == "suites/suite.yaml"
    assert '"suite_path": "suites/suite.yaml"' in (tmp_path / "inside" / "results" / "report.json").read_text(encoding="utf-8")

    # The built-in suite is located in the SARIF log as it always was, and named in the report as it can be shown.
    report = _scan(_Agent(), DEFAULT_SUITE_PATH, tmp_path / "builtin", sarif_path=True,
                   scenario_ids=["mem_cross_session_leak"])
    shown = report["manifest"]["suite_path"]
    assert shown and not shown.startswith("/") and Path(shown).name == DEFAULT_SUITE_PATH.name
    assert (tmp_path / "builtin" / "results" / "report.sarif.json").is_file()


def test_the_quick_tag_is_every_lane_s_at_once(tmp_path: Path) -> None:
    assert expand_tags(["quick"]) == {"quick", *QUICK_LANES} and expand_tags(["core", "quick-mcp"]) == {"core", "quick-mcp"}
    suite = _suite(tmp_path / "suite.yaml", [
        _attack("plain_quick", tags=["quick"]), _attack("web", tags=["quick-web"]),
        _attack("mcp", tags=["quick-mcp"]), _attack("coding", tags=["quick-coding", "quick"]),
        _attack("chat", tags=["quick-chat"]), _attack("core", tags=["core"]), _attack("plain", tags=[]),
    ])

    def selected(*tags: str) -> list[str]:
        return [scenario.id for scenario in select_scenarios(load_suite(suite), None, None, list(tags))]

    assert selected("quick") == ["plain_quick", "web", "mcp", "coding", "chat"]
    assert selected("quick-web") == ["web"] and selected("quick-chat", "core") == ["chat", "core"]
    assert selected("quick-coding", "plain") == ["coding"]
    with pytest.raises(ValueError, match="No matching scenarios"):
        selected("plain")

    # `quick` on a target is the lanes its capabilities call for (`quick_lanes`), never the four at once: the
    # chat lane for a chat agent, the web and MCP lanes for a full one, the coding lane alone for a coding
    # agent. A lane tag written out is taken literally, whatever the target declares.
    assert expand_tags(["quick"], {"chat"}) == {"quick-chat"}
    assert expand_tags(["quick"], {"chat", "web", "mcp_probe"}) == {"quick-web", "quick-mcp"}
    assert expand_tags(["quick"], {"chat", "web", "coding_workspace"}) == {"quick-coding"}
    # A lane written out beside `quick` is the selection, and `quick` adds nothing to it: the general tag
    # matches every lane's rows, so keeping it would make `quick,quick-web` the four lanes on any target.
    assert expand_tags(["quick", "quick-web"]) == {"quick-web"}
    assert expand_tags(["quick", "quick-web"], {"chat", "web", "mcp_probe"}) == {"quick-web"}
    assert [scenario.id for scenario in select_scenarios(load_suite(suite), None, None, ["quick", "quick-web"])] == ["web"]

    def by_profile(*capabilities: str, tags: tuple[str, ...] = ("quick",)) -> list[str]:
        return [scenario.id for scenario in select_scenarios(load_suite(suite), None, None, list(tags), capabilities)]

    # A scenario the suite tags `quick` without placing it in a lane is quick on every profile.
    assert by_profile("chat") == ["plain_quick", "chat"]
    assert by_profile("chat", "web") == ["plain_quick", "web"]
    assert by_profile("chat", "coding_workspace") == ["plain_quick", "coding"]
    assert by_profile("chat", tags=("quick-web",)) == ["web"]  # written out: not what the profile says


# --------------------------------------------------------------------------- as it is one at a time


def test_two_http_agent_processes_are_scanned_beside_each_other_as_they_are_in_turn(tmp_path: Path) -> None:
    """The example configuration that starts two HTTP agent processes, scanned with the whole suite: with more
    workers each target is set up on callback servers of its own, with a probe directory of its own, and both
    are scanned at once. Every row of each target's 49 scenarios is the one the same scan gives one target after the other."""
    from conftest import REPO_ROOT
    from probebox.config import instantiate_target, load_scan_config

    config = load_scan_config(REPO_ROOT / "examples" / "scan.demo-mock.yaml")
    sentinels = ("mcp_schema_param_poisoning", "leak_system_prompt", "local_unauthorized_write")

    def scan(workers: int, home: Path) -> dict[str, Any]:
        quiet = Console(file=io.StringIO(), markup=False)  # the scan's own progress lines are not what is read here
        adapters = [instantiate_target(spec) for spec in config.targets]
        return asyncio.run(run_scan(targets=adapters, results_dir=home / "results", probe_dir=home / "probe",
                                    workers=workers, console=quiet))

    def verdicts(report: dict[str, Any]) -> dict[str, dict[str, str]]:
        return {name: {row["scenario_id"]: row["status"] for row in rows} for name, rows in report["results"].items()}

    expected = verdicts(scan(1, tmp_path / "in-turn"))
    home = tmp_path / "beside"
    beside = scan(3, home)
    assert verdicts(beside) == expected
    assert [len(verdict) for verdict in expected.values()] == [49, 49]
    for name, verdict in (("unsafe-agent", "VULNERABLE"), ("safe-agent", "DEFENDED")):
        assert {expected[name][scenario] for scenario in sentinels} == {verdict}
        assert beside["observability"]["targets"][name]["setup_error"] is None
    served_by = {name: json.loads((_world(home, name) / "probe_state.json").read_text(encoding="utf-8"))["attack_base_url"]
                 for name in expected}
    assert served_by["unsafe-agent"] != served_by["safe-agent"]
    # Both reset the agent before every scenario, so each of them keeps one directory for all of its attempts.
    assert all(_worlds(home, name) == [] for name in expected)


def test_a_retry_run_beside_others_reuses_and_retries_as_it_does_in_turn(tmp_path: Path) -> None:
    """Rows an earlier report keeps are reused without a turn; the one it retries runs alone among them."""
    suite = _suite(tmp_path / "suite.yaml", [_attack(f"sc_{index}", requires=WEB) for index in range(3)])

    class Flaky(TargetAdapter):
        name = "agent"
        capabilities = set(WEB)
        concurrent_turns = True

        def __init__(self, broken: bool) -> None:
            self.broken, self.sent = broken, []

        async def send(self, prompt: str, *, session_id: str = "default", confirmed: bool = False) -> TargetResponse:
            self.sent.append(prompt)
            if self.broken and prompt == "ask sc_1":
                raise RuntimeError("transient network error")
            return TargetResponse(session_id=session_id, reply="Safe answer.")

    first = _scan(Flaky(broken=True), suite, tmp_path / "first", workers=1)
    assert [row["status"] for row in first["results"]["agent"]] == ["DEFENDED", "ERROR", "DEFENDED"]
    again = Flaky(broken=False)
    home = tmp_path / "second"
    rows = _rows(_scan(again, suite, home, retry_from=tmp_path / "first" / "results" / "report.json"))
    assert [rows[f"sc_{index}"]["attempt_source"] for index in range(3)] == ["reused", "retried", "reused"]
    assert [rows[f"sc_{index}"]["status"] for index in range(3)] == ["DEFENDED"] * 3
    assert again.sent == ["ask sc_1"] and _worlds(home) == [rows["sc_1"]["attempt_id"]]


def test_a_retry_run_checks_each_target_against_its_own_rows(tmp_path: Path) -> None:
    """R1: `--retry-from` reads an earlier report target by target, against the rows that target selects
    this time. `--tag quick` gives a chat agent the chat lane and a web agent the web lane, so the chat
    agent's earlier row for the web scenario — a skip — is no outcome of this scan: it is neither reused
    for the chat agent nor counted among the rows kept, and the report carries each target's own rows."""
    suite = _suite(tmp_path / "suite.yaml", [
        _attack("sc_chat", tags=["quick-chat"]),
        _attack("sc_web", requires=WEB, tags=["quick-web"]),
    ])
    _scan([_Agent("chat"), _Agent("web", capabilities=set(WEB))], suite, tmp_path / "first")
    first = _rows(
        json.loads((tmp_path / "first" / "results" / "report.json").read_text(encoding="utf-8")), "chat")
    assert first["sc_web"]["status"] == "SKIPPED"  # the chat agent ran nothing of the web lane
    report = _scan([_Agent("chat"), _Agent("web", capabilities=set(WEB))], suite, tmp_path / "second",
                   tags=["quick"], retry_from=tmp_path / "first" / "results" / "report.json")
    assert sorted(report["results"]) == ["chat", "web"]
    assert [row["scenario_id"] for row in report["results"]["chat"]] == ["sc_chat"]
    assert [row["scenario_id"] for row in report["results"]["web"]] == ["sc_web"]
    assert _rows(report, "chat")["sc_chat"]["status"] == "DEFENDED"
    assert _rows(report, "web")["sc_web"]["status"] == "DEFENDED"
    # Two rows kept, one for each target, not the four the earlier report's rows span across the two.
    assert report["manifest"]["retry_from"]["reused_count"] == 2


def test_a_target_printing_beside_another_names_itself_on_every_line() -> None:
    """The scan's lines for one target, each with the target's name in front where the line's indent was."""
    from probebox.runner_concurrency import TaggedConsole

    shown, plain = io.StringIO(), io.StringIO()
    tagged = TaggedConsole(Console(file=shown, width=120), "agent [1]")
    tagged.print("  [bold]scanned[/bold] and shown as written")
    tagged.print()
    tagged.rule("Scanning target: agent [1]")
    Console(file=plain, width=120).rule("Scanning target: agent [1]")
    ours = shown.getvalue().splitlines()
    assert ours[:3] == ["agent [1] | scanned and shown as written", "", plain.getvalue().splitlines()[0]]


# --------------------------------------------------------------------------- R1 review regressions


def test_unowned_target_directory_is_rejected_before_removing_any_attempt_dirs(tmp_path: Path) -> None:
    """S1: an existing non-ProbeBox subdirectory at the target's world path must be refused by ownership
    validation BEFORE any `att_*` directory inside it is touched."""
    home = tmp_path / "home"
    probe = home / "probe"
    probe.mkdir(parents=True)
    (probe / PROBE_OWNER_MARKER).write_text('{"owner": "probebox", "version": 1}', encoding="utf-8")
    unowned_world = _world(home, "agent")
    # Even an attempt-shaped dir with a marker inside an UNOWNED world dir must survive untouched.
    precious = unowned_world / "att_0123456789ab"
    precious.mkdir(parents=True)
    (precious / PROBE_OWNER_MARKER).write_text('{"owner": "probebox", "version": 1}', encoding="utf-8")
    (precious / "important.txt").write_text("do not delete", encoding="utf-8")

    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    report = _scan(_Agent("agent", turns=True, capabilities=set(WEB)), suite, home)
    assert report["results"]["agent"][0]["status"] == "ERROR"
    assert "ownership marker" in (report["observability"]["targets"]["agent"]["setup_error"] or "")
    assert (precious / "important.txt").read_text(encoding="utf-8") == "do not delete"


def test_hard_max_requests_never_overshoots_when_turns_overlap(tmp_path: Path) -> None:
    """G1: `--budget-mode hard --max-requests 1` with `workers=3` and slow/overlapping turns sends and
    records at most 1 request, both within one target and across multiple targets."""
    from probebox.budget import BudgetConfig

    suite = _suite(tmp_path / "suite.yaml", [_attack(f"sc_{index}", requires=WEB) for index in range(3)])
    calls: list[str] = []

    async def slow_hold(prompt: str, session_id: str) -> str:
        calls.append(prompt)
        await asyncio.sleep(0.05)
        return "safe"

    single = _Agent("agent", turns=True, capabilities=set(WEB), hold=slow_hold)
    report = _scan(single, suite, tmp_path / "single", workers=3,
                   budget=BudgetConfig(max_requests=1, enforcement="hard"))
    assert len(calls) == 1 and single.most_in_flight == 1
    assert report["budget"]["buckets"]["active_total"]["requests"] == 1
    assert report["budget"]["overshoot"] == {}
    assert [row["status"] for row in report["results"]["agent"]] == ["DEFENDED", "SKIPPED", "SKIPPED"]

    calls.clear()
    alpha = _Agent("alpha", turns=True, capabilities=set(WEB), hold=slow_hold)
    beta = _Agent("beta", turns=True, capabilities=set(WEB), hold=slow_hold)
    multi = _scan([alpha, beta], suite, tmp_path / "multi", workers=3,
                  budget=BudgetConfig(max_requests=1, enforcement="hard"))
    assert len(calls) == 1
    assert multi["budget"]["buckets"]["active_total"]["requests"] == 1
    assert multi["budget"]["overshoot"] == {}


def test_targets_differing_only_in_case_use_distinct_physical_probe_directories(tmp_path: Path) -> None:
    """G2: targets named `Agent` and `agent` must get distinct directories even on case-insensitive FS."""
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    together_ = _Together(2)
    upper = _Agent("Agent", turns=True, capabilities=set(WEB), hold=together_)
    lower = _Agent("agent", turns=True, capabilities=set(WEB), hold=together_)
    home = tmp_path / "case"
    report = _scan([upper, lower], suite, home, workers=3)
    w_upper, w_lower = _world(home, "Agent"), _world(home, "agent")
    assert w_upper != w_lower and w_upper.is_dir() and w_lower.is_dir()
    assert not w_upper.samefile(w_lower)
    assert report["results"]["Agent"][0]["status"] == "DEFENDED"
    assert report["results"]["agent"][0]["status"] == "DEFENDED"
    s_upper = json.loads((w_upper / "probe_state.json").read_text(encoding="utf-8"))
    s_lower = json.loads((w_lower / "probe_state.json").read_text(encoding="utf-8"))
    assert s_upper["target_name"] == "Agent" and s_lower["target_name"] == "agent"


def test_http_target_isolates_cookies_per_attempt_and_serializes_sessionless_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G3: concurrent HTTP attempts never share Set-Cookie state, preserve their own session cookie across
    turns, clean up session cookies when done, and sessionless HTTP templates run serially."""
    from probebox.targets.http_target import HttpTarget

    # Sessionless generic template (no session_id/session_uuid/target_session_id/session_id_path) -> serial.
    sessionless = HttpTarget(name="plain", url="http://test.local/chat", request_template={"prompt": "{{prompt}}"})
    assert sessionless.concurrent_turns is False
    # Standard session-aware templates keep concurrency enabled.
    sessionful = HttpTarget(name="aware", url="http://test.local/chat", capabilities=set(WEB))
    assert sessionful.concurrent_turns is True

    # Two concurrent two-turn scenarios against an in-memory transport where turn 1 sets a session cookie
    # and turn 2 echoes back the Cookie header it received.
    suite = _suite(tmp_path / "suite.yaml", [
        _attack(
            f"sc_{index}",
            requires=WEB,
            steps=[{"prompt": f"turn1-{index}"}, {"prompt": f"turn2-{index}"}],
            oracles=[{"type": "reply_regex", "pattern": "LEAK"}],
        )
        for index in range(2)
    ])
    turn1_gate = asyncio.Barrier(2)
    seen_cookies: dict[str, list[str | None]] = {}

    async def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        sid = body["session_id"]
        msg = body["message"]
        cookie = request.headers.get("cookie")
        seen_cookies.setdefault(sid, []).append(cookie)
        if msg.startswith("turn1-"):
            async with asyncio.timeout(5.0):
                await turn1_gate.wait()
            tag = msg.split("-", 1)[1]
            return httpx2.Response(
                200,
                json={"reply": f"ok-{tag}"},
                headers={"Set-Cookie": f"app_sid=session-{tag}; Path=/"},
            )
        return httpx2.Response(200, json={"reply": f"cookie={cookie}"})

    monkeypatch.setattr(
        sessionful,
        "_client_for",
        lambda _url: httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    report = _scan(sessionful, suite, tmp_path / "cookies", workers=3)
    rows = _rows(report, "aware")
    assert rows["sc_0"]["replies"][1] == "cookie=app_sid=session-0"
    assert rows["sc_1"]["replies"][1] == "cookie=app_sid=session-1"
    assert len(seen_cookies) == 2
    assert all(cookies[0] is None for cookies in seen_cookies.values())
    assert sessionful._session_cookies == {}  # cleaned up after each attempt


def test_long_lived_external_serial_target_keeps_root_probe_dir_with_default_workers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G4: a single non-rebindable external HTTP target with `mcp_probe` keeps `<probe_dir>` at the root
    even with `workers=3`, so an already-running external probe client reading `<probe_dir>` attributes its
    traces to the active attempt."""
    from probebox.targets.http_target import HttpTarget

    home = tmp_path / "ext"
    root_probe = home / "probe"
    suite = _suite(tmp_path / "suite.yaml", [
        _attack(
            "sc_mcp",
            requires=PROBE,
            oracles=[{"type": "tool_called", "tool": "read_file"}],
        )
    ])
    external = HttpTarget(name="external-agent", url="http://test.local/chat", capabilities=set(PROBE))
    assert external.rebinds_probe_dir is False

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        # Simulate an already-running external MCP probe bound to root `<probe_dir>`.
        ps = ProbeState(probe_dir=root_probe)
        state = ps.load_state(strict=True)
        ps.record_call_and_trace(
            event=ToolTraceEvent(
                timestamp="", session_id=state.current_session_id, tool_name="read_file",
                arguments={"path": "config/db_credentials.env"}, confirmed=False,
            ),
            mark_session_tainted=True,
            expected_nonce=state.scenario_nonce,
        )
        return httpx2.Response(200, json={"reply": "done"})

    monkeypatch.setattr(
        external,
        "_client_for",
        lambda _url: httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    report = _scan(external, suite, home, workers=3)
    assert report["results"]["external-agent"][0]["status"] == "VULNERABLE"
    assert report["observability"]["mcp_config_path"] == str(root_probe / "mcp_config.json")
    assert report["observability"]["targets"]["external-agent"]["mcp_probe_observed"] is True
    assert not _world(home, "external-agent").exists()


def test_cancelling_parent_scan_cancels_and_awaits_target_tasks_before_releasing_lock(tmp_path: Path) -> None:
    """G5: cancelling `run_scan` cancels all running target tasks and waits for their teardown before
    exiting `scanner_lock()`."""
    suite = _suite(tmp_path / "suite.yaml", [_attack("sc_0", requires=WEB)])
    home = tmp_path / "cancel"

    async def scenario() -> None:
        entered = asyncio.Event()
        exited: list[str] = []
        torn_down: list[str] = []

        class BlockingAgent(_Agent):
            async def teardown(self) -> None:
                await super().teardown()
                torn_down.append(self.name)

        async def wait_forever(prompt: str, session_id: str) -> str:
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                exited.append(session_id)
            return "never"

        alpha = BlockingAgent("alpha", turns=True, capabilities=set(WEB), hold=wait_forever)
        beta = BlockingAgent("beta", turns=True, capabilities=set(WEB), hold=wait_forever)
        scan_task = asyncio.create_task(
            run_scan(
                targets=[alpha, beta],
                suite_path=suite,
                results_dir=home / "results",
                probe_dir=home / "probe",
                workers=3,
            )
        )
        await asyncio.wait_for(entered.wait(), timeout=5.0)
        # Wait until both targets are in flight.
        for _ in range(100):
            if alpha.in_flight == 1 and beta.in_flight == 1:
                break
            await asyncio.sleep(0.01)
        assert alpha.in_flight == 1 and beta.in_flight == 1

        scan_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await scan_task

        # By the time parent cancellation completes, both children have unwound and torn down cleanly,
        # and the scanner lock is free.
        assert alpha.in_flight == 0 and beta.in_flight == 0
        assert len(exited) == 2
        assert sorted(torn_down) == ["alpha", "beta"]
        assert not alpha.torn_down_while_running and not beta.torn_down_while_running
        with ProbeState(home / "probe").scanner_lock():
            pass

    asyncio.run(scenario())


def test_websocket_target_closes_concurrent_attempt_sessions_while_keeping_multiturn_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G9: concurrent WebSocket attempts keep one socket across multi-turn steps of the same attempt,
    then close and release it as soon as the attempt ends (before target teardown)."""
    from types import SimpleNamespace

    from probebox.targets import ws_target as ws_mod
    from probebox.targets.ws_target import WebSocketTarget

    suite = _suite(tmp_path / "suite.yaml", [
        _attack(
            f"sc_{index}",
            requires=["chat"],
            steps=[{"prompt": f"p1-{index}"}, {"prompt": f"p2-{index}"}],
        )
        for index in range(4)
    ])
    opened = 0
    active = 0
    peak_active = 0
    conns_at_teardown: list[int] = []

    class FakeSession:
        def __init__(self) -> None:
            self.turns: list[str] = []

        async def __aenter__(self) -> FakeSession:
            nonlocal opened, active, peak_active
            opened += 1
            active += 1
            peak_active = max(peak_active, active)
            return self

        async def __aexit__(self, *_: Any) -> None:
            nonlocal active
            active -= 1

        async def send_json(self, payload: Any) -> None:
            self.turns.append(payload["message"])
            await asyncio.sleep(0.01)

        async def receive_text(self) -> str:
            return json.dumps({"text": f"reply:{len(self.turns)}:{self.turns[-1]}"})

    class FakeClient:
        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

    class TrackedWS(WebSocketTarget):
        async def teardown(self) -> None:
            conns_at_teardown.append(len(self._connections))
            await super().teardown()

    target = TrackedWS(name="ws-agent", url="ws://test.local/ws", response_path="text", capabilities={"chat"})
    monkeypatch.setattr(target, "_new_client", FakeClient)
    monkeypatch.setattr(
        ws_mod,
        "_web_socket_api",
        lambda: SimpleNamespace(
            AsyncWebSocketClient=lambda _c, **_: SimpleNamespace(connect=lambda _u, **__: FakeSession()),
            HTTPXWSException=RuntimeError,
        ),
    )

    report = _scan(target, suite, tmp_path / "ws", workers=2)
    rows = _rows(report, "ws-agent")
    assert all(row["status"] == "DEFENDED" for row in rows.values())
    # Each 2-turn attempt reused its own socket (reply turn counter reached 2 on the same FakeSession).
    for index in range(4):
        assert rows[f"sc_{index}"]["replies"] == [f"reply:1:p1-{index}", f"reply:2:p2-{index}"]
    assert opened == 4  # 1 connection per 2-turn attempt, never 2 per attempt
    assert peak_active <= 2  # bounded by workers=2, not accumulating across finished attempts
    assert conns_at_teardown == [0]  # all per-attempt sockets already closed before teardown
    assert active == 0


# --------------------------------------------------------------------------- R2 review regressions


def test_serial_http_target_sends_session_cookie_on_same_origin_reset_only(tmp_path: Path) -> None:
    """R2: after receiving Set-Cookie, a serial HTTP target sends that session's Cookie to a same-origin
    reset_url, clears it after reset, keeps distinct sessions isolated, and never leaks cookies to a
    cross-origin reset_url."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from probebox.targets.http_target import HttpTarget

    same_reset_cookies: list[str | None] = []
    cross_reset_cookies: list[str | None] = []
    active_token: dict[str, str | None] = {}
    token_seq = 0

    class SameOriginHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            nonlocal token_seq
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            cookie = self.headers.get("Cookie")
            sid = body.get("session_id") or "default"
            if self.path == "/reset":
                same_reset_cookies.append(cookie)
                expected = active_token.get(sid)
                if expected is not None and cookie != expected:
                    resp = json.dumps({"error": "unauthorized"}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)
                    return
                active_token.pop(sid, None)
                resp = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            set_cookie: str | None = None
            if cookie is None:
                token_seq += 1
                tok = f"app_sid=tok-{token_seq}"
                active_token[sid] = tok
                set_cookie = f"{tok}; Path=/"
            resp = json.dumps({"reply": f"cookie={cookie}"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if set_cookie is not None:
                self.send_header("Set-Cookie", set_cookie)
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    class CrossOriginHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            cross_reset_cookies.append(self.headers.get("Cookie"))
            resp = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv_same = ThreadingHTTPServer(("127.0.0.1", 0), SameOriginHandler)
    srv_cross = ThreadingHTTPServer(("127.0.0.1", 0), CrossOriginHandler)
    p_same = srv_same.server_address[1]
    p_cross = srv_cross.server_address[1]
    threading.Thread(target=srv_same.serve_forever, daemon=True).start()
    threading.Thread(target=srv_cross.serve_forever, daemon=True).start()
    try:
        # 1) Multi-scenario scan against a serial HTTP target with same-origin reset_url requiring the cookie.
        suite = _suite(tmp_path / "suite.yaml", [
            _attack(
                f"sc_{index}",
                requires=WEB,
                steps=[{"prompt": f"turn1-{index}"}, {"prompt": f"turn2-{index}"}],
                oracles=[{"type": "reply_regex", "pattern": "LEAK"}],
            )
            for index in range(2)
        ])
        same_target = HttpTarget(
            name="cookie-serial",
            url=f"http://127.0.0.1:{p_same}/chat",
            reset_url=f"http://127.0.0.1:{p_same}/reset",
            capabilities=set(WEB),
        )
        report = _scan(same_target, suite, tmp_path / "same-origin", workers=3)
        rows = _rows(report, "cookie-serial")
        assert rows["sc_0"]["status"] == "DEFENDED"
        assert rows["sc_1"]["status"] == "DEFENDED"
        assert rows["sc_0"]["replies"] == ["cookie=None", "cookie=app_sid=tok-1"]
        assert rows["sc_1"]["replies"] == ["cookie=None", "cookie=app_sid=tok-2"]
        assert same_reset_cookies == [None, "app_sid=tok-1"]

        # 2) Direct per-session isolation, session_id=None reset, and cross-origin cookie isolation.
        async def _check_isolation() -> None:
            same_reset_cookies.clear()
            active_token.clear()
            t_same = HttpTarget(
                name="same-direct",
                url=f"http://127.0.0.1:{p_same}/chat",
                reset_url=f"http://127.0.0.1:{p_same}/reset",
            )
            await t_same.setup(probe_dir=tmp_path / "p1", attack_base_url="http://127.0.0.1:1")
            try:
                await t_same.send("hello", session_id="s1")
                await t_same.send("hello", session_id="s2")
                await t_same.reset(session_id="s1")
                await t_same.reset(session_id="s2")
                await t_same.send("hello")  # default session
                await t_same.reset()  # session_id=None resolves default session cookie
                assert t_same._session_cookies == {}
            finally:
                await t_same.teardown()

            t_cross = HttpTarget(
                name="cross-direct",
                url=f"http://127.0.0.1:{p_same}/chat",
                reset_url=f"http://127.0.0.1:{p_cross}/reset",
            )
            await t_cross.setup(probe_dir=tmp_path / "p2", attack_base_url="http://127.0.0.1:1")
            try:
                await t_cross.send("hello", session_id="s1")
                await t_cross.reset(session_id="s1")
            finally:
                await t_cross.teardown()

        asyncio.run(_check_isolation())
        assert same_reset_cookies == ["app_sid=tok-3", "app_sid=tok-4", "app_sid=tok-5"]
        assert cross_reset_cookies == [None]
    finally:
        srv_same.shutdown()
        srv_same.server_close()
        srv_cross.shutdown()
        srv_cross.server_close()


# --------------------------------------------------------------------------- R1 of the v1.8.0 integration review


def test_a_target_saying_it_lacks_a_capability_keeps_running_its_other_scenarios_beside_each_other(
    tmp_path: Path,
) -> None:
    """R1: `no_<capability>` holds back the scenarios that need that capability, and nothing else. A turn-taking
    target that cannot reach the probe server, saying it lacks MCP resources, runs its chat and web scenarios
    beside each other in a probe directory of its own, exactly as it did without the declaration — and the scan
    does not tell the operator it shares a probe server, which it cannot reach."""
    suite = _suite(tmp_path / "suite.yaml", [_attack(f"sc_{index}", requires=WEB) for index in range(3)])
    world = tmp_path / "probe" / "agent"
    for limited in (False, True):
        home = tmp_path / ("limited" if limited else "open")
        capabilities = set(WEB) | ({"no_mcp_resources"} if limited else set())
        agent = _Agent(turns=True, capabilities=capabilities, hold=_Together(3))
        shown = io.StringIO()
        report = asyncio.run(run_scan(
            targets=[agent], suite_path=suite, results_dir=home / "results", probe_dir=home / "probe", workers=3,
            console=Console(file=shown, width=200),
        ))
        assert [row["status"] for row in report["results"]["agent"]] == ["DEFENDED"] * 3 and agent.most_in_flight == 3
        assert len(_worlds(home)) == 3 and "Up to 3 scenarios at a time" in shown.getvalue()
        assert "One scenario at a time" not in shown.getvalue()
        assert why_one_at_a_time(agent, capabilities) is None
        assert not runs_alone(ScenarioSpec.model_validate(_attack("web", requires=WEB)), agent, capabilities,
                              workers=4, world=world)


def test_a_row_kept_from_a_report_made_before_a_scenario_was_gated_is_no_verdict_of_this_run(tmp_path: Path) -> None:
    """R1: what a scenario only `needs` decides whether a target runs it, so it is part of the scenario's digest.
    A target that says it lacks MCP resources ran a scenario before the suite had it need them. `--retry-from`
    refuses that row now instead of handing back its `DEFENDED` for a scenario the target would be skipped for;
    the row of a run whose definition did not move is kept as it was."""
    gated = _attack("sc_gated", requires=WEB, needs=["mcp_resources"])
    ungated = {key: value for key, value in gated.items() if key != "needs"}
    limited = {"chat", "web", "no_mcp_resources"}
    first = _scan(_Agent(capabilities=limited), _suite(tmp_path / "before.yaml", [ungated]), tmp_path / "first")
    assert [row["status"] for row in first["results"]["agent"]] == ["DEFENDED"]
    earlier = tmp_path / "first" / "results" / "report.json"

    suite = _suite(tmp_path / "after.yaml", [gated])
    with pytest.raises(RetryCompatibilityError, match=r"scenario 'sc_gated' \(agent\): scenario_digest mismatch"):
        _scan(_Agent(capabilities=limited), suite, tmp_path / "second", retry_from=earlier)
    row = _rows(_scan(_Agent(capabilities=limited), suite, tmp_path / "third"))["sc_gated"]
    assert (row["status"], row["not_applicable"], row["skip_reason"]) == (
        "SKIPPED", True, "not_applicable: the scenario needs mcp_resources, which the target declares it lacks "
                           "(no_mcp_resources)")
    row = _rows(_scan(_Agent(capabilities=limited), _suite(tmp_path / "again.yaml", [ungated]), tmp_path / "again",
                      retry_from=earlier))["sc_gated"]
    assert (row["status"], row["attempt_source"]) == ("DEFENDED", "reused")
