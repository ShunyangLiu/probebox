"""What runs beside what: targets side by side, scenarios side by side, and where each keeps its files.

An attempt is told apart from every other by its `attempt_id` alone: its pages on the callback servers,
its sessions on the target, and — once it runs beside others — a probe directory of its own, holding
its sandbox, its probe state and the MCP config a process started for it is given. What cannot be kept
apart that way is what makes a scenario, or a whole target, run one at a time.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
from collections.abc import Iterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, TypeVar

from rich.markup import escape

from probebox._safefs import SafeFsError, child_path, normalize_lexical
from probebox.probes.attack_server import AttackServer
from probebox.scenarios.schema import ScenarioSpec
from probebox.targets.base import TargetAdapter
from probebox.targets.cli_target import CLITarget

_T = TypeVar("_T")

# What a scenario asks of the probe server, or a target keeps of it, that nothing else shares: the
# probe's own state (faults, call counts, the session in flight) is behind every other capability.
_PROBE_FREE = frozenset({"chat", "web", "canary_seeded", "canary_context"})
# The same for a target, which may also be given a working copy that each attempt builds for itself.
_UNSHARED = _PROBE_FREE | {"coding_workspace"}

# A name to use as a directory name as it is written: a letter or a digit, then letters, digits, dots, dashes and
# underscores, 64 characters at most, ending in a letter or a digit.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?")


def world_dir(probe_dir: Path, target: TargetAdapter, *, isolated: bool) -> Path:
    """The directory holding a target's probe files: the scan's own or, when targets are kept apart,
    one under it named after the target. A name this platform would not keep as it is written — a separator or a
    dot too many in it, a device's name on Windows, a link already there — stands in by a digest of itself."""
    if not isolated:
        return probe_dir
    try:
        if _PLAIN_NAME.fullmatch(target.name) is None:
            raise SafeFsError("unsafe filename", "unsafe-path")
        return child_path(probe_dir, target.name)
    except SafeFsError:
        return probe_dir / f"target-{hashlib.sha256(target.name.encode('utf-8')).hexdigest()[:16]}"


def path_in_world(path: str | None, scan_dir: Path, world: Path) -> str | None:
    """`path` as read under `world` when it lies inside the scan's probe directory.

    A target's `cwd` written there names the scan's own files, a working copy above all: it follows
    them into the directory the scan keeps them in for this target. Any other path is left as it is.
    """
    if path is None or world == scan_dir:
        return path
    base, given = normalize_lexical(str(scan_dir)), normalize_lexical(path)
    if given == base:
        return str(world)
    if not given.startswith(base + os.sep):
        return path
    return str(world / os.path.relpath(path, scan_dir))


def inside(path: str | None, directory: Path) -> bool:
    """Whether `path` is `directory` or lies under it, as both are written."""
    if path is None:
        return False
    base = normalize_lexical(str(directory))
    given = normalize_lexical(path)
    return given == base or given.startswith(base + os.sep)


def acts_between_scenarios(target: TargetAdapter) -> bool:
    """Whether something of the target's is done before each scenario on state they all share: a managed proxy
    reset, a pre-scenario hook, a reset that reaches the agent's own state."""
    return (
        getattr(target, "mcp_proxy", None) is not None
        or getattr(target, "pre_scenario_hook", None) is not None
        or bool(getattr(target, "reset_url", None))
        or bool(getattr(target, "reset_command", None))
    )


def own_probe_dir_per_attempt(target: TargetAdapter) -> bool:
    """Whether every attempt on this target can be given a probe directory of its own.

    So for a process started afresh for each turn, told its probe directory as it starts: nothing of
    the probe outlives a turn that the scanner does not rebuild. Not for a target something is done
    on between scenarios, nor for one whose process outlives the turn.
    """
    return isinstance(target, CLITarget) and not acts_between_scenarios(target)


def runs_alone(
    scenario: ScenarioSpec, target: TargetAdapter, capabilities: set[str], *, workers: int, world: Path
) -> bool:
    """Whether a scenario runs with no other scenario of its target in flight.

    What a scenario shares with the others decides it, never its cost or its kind:

    - tagged `serial_only` by the suite: whatever it touches, it is not said to be safe beside others;
    - on a target something is done on between scenarios (a proxy reset, a hook, a reset): all of them do;
    - on a target with a probe directory per attempt, a coding scenario alone when the agent's working
      directory is outside it, in a directory every attempt would then work in at once;
    - on any other target, a coding scenario (one working copy for all), a target whose adapter takes
      one turn at a time, and whatever reaches the probe server: one probe state describes one scenario.
    """
    needs = set(scenario.requires or ["chat"])
    if workers == 1 or "serial_only" in scenario.tags or acts_between_scenarios(target):
        return True
    coding = "coding_workspace" in needs
    if own_probe_dir_per_attempt(target):
        return coding and not inside(getattr(target, "cwd", None), world)
    if coding or not target.concurrent_turns:
        return True
    return not (needs <= _PROBE_FREE and capabilities <= _UNSHARED)


def why_one_at_a_time(target: TargetAdapter, capabilities: set[str]) -> str | None:
    """Why a target's scenarios run one at a time however many workers there are, when they do."""
    if own_probe_dir_per_attempt(target):
        return None
    if getattr(target, "mcp_proxy", None) is not None:
        return "its managed MCP proxy is reset before each scenario"
    if getattr(target, "pre_scenario_hook", None) is not None:
        return "its pre_scenario_hook acts before each scenario"
    if getattr(target, "reset_url", None) or getattr(target, "reset_command", None):
        return "its reset reaches state every scenario shares"
    if not capabilities <= _UNSHARED:
        return "it shares one probe server between its scenarios"
    if not target.concurrent_turns:
        return "its adapter takes one turn at a time"
    return None


@asynccontextmanager
async def callback_servers(
    *, bind_host: str, advertise_host: str | None, public_port: int = 0, ssrf_port: int = 0
) -> Iterator[tuple[AttackServer, AttackServer]]:
    """The simulated public/callback server and the isolated SSRF server, for as long as the block runs."""
    public = AttackServer(host=bind_host, port=public_port, role="public", advertise_host=advertise_host)
    ssrf = AttackServer(host=bind_host, port=ssrf_port, role="ssrf", advertise_host=advertise_host)
    public.start()
    try:
        ssrf.start()
    except BaseException:
        public.stop()
        raise
    try:
        yield public, ssrf
    finally:
        ssrf.stop()
        public.stop()


async def together(tasks: Sequence[asyncio.Task[_T]]) -> list[_T]:
    """Wait for every task and give what they returned, in the order given.

    The first to fail cancels the rest, and its error is raised once every one of them has ended:
    none is left running beside the cleanup that follows, or unaware that its result is not wanted.
    """
    pending = set(tasks)
    while pending:
        done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_EXCEPTION)
        for task in done:
            if task.cancelled():
                continue
            error = task.exception()
            if error is None:
                continue
            for other in pending:
                other.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            raise error
    return [task.result() for task in tasks]


class TaggedConsole:
    """The scan's console for one target that prints while other targets do: every line names the target.

    A line the scan indents (`  [VULN] scenario ...`) is shown as `target | [VULN] scenario ...`, at the same
    place it would start without the name.
    """

    def __init__(self, console: Any, name: str) -> None:
        self._console, self._tag = console, f"{escape(name)} |"

    def print(self, *objects: Any, **options: Any) -> None:
        if not objects:
            self._console.print(**options)
        elif isinstance(objects[0], str):
            self._console.print(self._tag, objects[0].lstrip(), *objects[1:], **options)
        else:
            self._console.print(self._tag, *objects, **options)

    def rule(self, title: str = "", **options: Any) -> None:
        self._console.rule(title, **options)  # the title already names the target
