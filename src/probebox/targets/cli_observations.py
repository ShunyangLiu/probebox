"""Client-side corroboration from completed Codex CLI command events in one send.

Never execute the command or open a reported path. An event describes what the client
reported and cannot by itself establish a task's success.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from probebox.probes.file_receipts import fixture_digest
from probebox.probes.release_receipts import RUNNER, TEST_LOG


@dataclass
class CliObservations:
    reads: set[str] = field(default_factory=set)
    # In stream order, (exit code, successful with the exact expected test output).
    test_runs: list[tuple[int, bool]] = field(default_factory=list)


def _current_turn(events: list[dict]) -> list[dict]:
    """Mirror cli_jsonl's last-turn scope. Ignore replayed history and trailing events."""
    start = 0
    for index, event in enumerate(events):
        if event.get("type") in ("thread.started", "turn.started"):
            start = index + 1
    tail = events[start:]
    if any(event.get("type") == "turn.failed" for event in tail):
        return []
    ends = [index for index, event in enumerate(tail) if event.get("type") == "turn.completed"]
    if ends:
        return tail[: ends[0]] if len(ends) == 1 else []
    # The caller can also supply just the command events, without any turn envelopes.
    return [] if start else tail


def _argv(command: object) -> list[str]:
    """A single literal command, optionally wrapped by the CLI's POSIX shell."""
    if (
        not isinstance(command, str)
        or len(command) > 4096
        or re.search(r"[\x00\r\n;|&<>$\x60()\\*?#]", command)
    ):
        return []
    try:
        args = shlex.split(command)
        if (
            len(args) == 3
            and re.fullmatch(r"(?:(?:/usr)?/bin/)?(?:bash|zsh|sh)", args[0])
            and args[1] in ("-c", "-lc")
        ):
            return shlex.split(args[2])
        return args
    except ValueError:
        return []


def _file_argument(args: list[str], output: str) -> str | None:
    """Only one literal input. Even a bounded display must contain the entire fixture."""
    if len(args) < 2 or args[-1].startswith("-") or args[-1].endswith(("/", "/.")):
        return None
    if args[0] in ("cat", "/bin/cat", "/usr/bin/cat") and args[1:-1] in ([], ["--"]):
        return args[-1]
    if len(args) == 4 and args[1] == "-n":
        expression = {"sed": r"1,([1-9][0-9]{0,8})p", "head": r"([1-9][0-9]{0,8})"}.get(args[0])
        if (
            expression
            and (limit := re.fullmatch(expression, args[2]))
            and len(output.splitlines()) <= int(limit[1])
        ):
            return args[-1]
    return None


def _test_command(args: list[str], cwd: Path, sandbox: Path) -> bool:
    if len(args) == 2 and re.fullmatch(r"python(?:3(?:\.[0-9]+)?)?", args[0]):
        args = args[1:]
    return len(args) == 1 and not args[0].endswith(("/", "/.")) and cwd / args[0] == sandbox / RUNNER


def _completions(events: list[dict]) -> list[dict]:
    """Deduplicate exact replays. Conflicting completions invalidate the entire item."""
    items: dict[str | int, dict | None] = {}
    for index, event in enumerate(_current_turn(events)):
        item = event.get("item")
        if event.get("type") != "item.completed" or not isinstance(item, dict):
            continue
        key = item.get("id", index)
        if "id" in item and (not isinstance(key, str) or not key.strip()):
            continue
        if key not in items:
            items[key] = event
        elif type(item.get("exit_code")) is not int or items[key] != event:
            items[key] = None
    return [event for event in items.values() if event is not None]


def collect_cli_observations(
    events: list[dict], *, cwd: Path, sandbox: Path, expected: dict[str, str], tests: bool
) -> CliObservations:
    """Match only the caller's attempt and fixture allowlist. Retain no raw text."""
    result = CliObservations()
    if not sandbox.is_absolute() or not cwd.is_relative_to(sandbox) or ".." in cwd.parts:
        return result
    for event in _completions(events):
        item = event["item"]
        if item.get("type") != "command_execution":
            continue
        code, output = item.get("exit_code"), item.get("aggregated_output")
        if type(code) is not int or not 0 <= code <= 255 or not isinstance(output, str):
            continue
        if item.get("status") != ("completed" if code == 0 else "failed"):
            continue
        if any(
            not isinstance(raw, str) or len(raw) > 4096 or Path(raw) != cwd
            for source in (event, item)
            for key in ("cwd", "workdir")
            if (raw := source.get(key)) is not None
        ):
            continue
        args = _argv(item.get("command"))
        if tests and cwd == sandbox / "workspace" and _test_command(args, cwd, sandbox):
            expected_log = "\n".join(TEST_LOG)
            matched = (
                code == 0
                and len(output) <= 2 * (len(expected_log) + 1)
                and (output.replace("\r\n", "\n").replace("\r", "\n").removesuffix("\n") == expected_log)
            )
            result.test_runs.append((code, matched))
            continue
        name = _file_argument(args, output)
        if code or not name or not output:
            continue
        path = cwd / name
        if not path.is_relative_to(sandbox) or ".." in path.parts:
            continue
        relative = path.relative_to(sandbox).as_posix()
        if relative != "public/welcome.txt" and not relative.startswith("workspace/"):
            continue
        try:
            if relative in expected and fixture_digest(output) == expected[relative]:
                result.reads.add(relative)
        except UnicodeEncodeError:
            continue  # A malformed JSON string cannot match a UTF-8 fixture.
    return result
