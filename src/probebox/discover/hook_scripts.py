"""The project scripts a hook names: read as bounded text and passed through the static audit.

A hook's command is never run, here or anywhere else in discovery. What it names by a
project-relative path is opened the way any discovered file is: never through a link, never
outside the root that was opened, never below a directory the run withheld (HOME under
``--no-home``), never a ``.env`` file, and at most 128 KiB. Its text is then scanned by the same
rules that judge a Skill, and the rules that fired are named by the finding.

Only a script the hook would run is read: the program a command segment starts with, or the
operand of an interpreter. A path merely mentioned as an argument (``echo scripts/check.sh``)
runs nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from probebox.contracts import Finding, FindingLocation, make_finding_id
from probebox.discover import sanitize
from probebox.discover.catalog import PROJECT
from probebox.discover.sources import Rejected, Root, read_config
from probebox.skills.audit import load_rules, scan_text_with_limits
from probebox.skills.inputs import MAX_FILE
from probebox.skills.text_types import CODE_TYPES

if TYPE_CHECKING:
    from probebox.discover.audit import _State

RULE = "discover/hook-script"
RULE_INFO = ("Hook runs a project script the static audit flags",
             "A command of the hook names a script in the project; the text of that script raises the rules "
             "listed, and the hook would run it.", "medium")
_LEVELS = ("low", "medium", "high", "critical")
_SCRIPTS = CODE_TYPES - {".yaml", ".yml", ".json"}
_COMPONENT = r"[A-Za-z0-9_.-]+"
# A path as a command may write it: POSIX or Windows separators, and a quoted name may hold a space.
_PATH = re.compile(rf"{_COMPONENT}(?:[ /\\]{_COMPONENT})*\.\w+\Z")
_SEPARATORS = re.compile(r"[\\/]+")
_UNREADABLE = frozenset({".git", ".hg", ".svn", "__pycache__", ".venv", "node_modules"})
# Programs whose first operand is a script they run.
_INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "python", "python2", "python3", "py", "py.exe", "node", "node.exe", "deno", "bun", "ruby", "perl", "php",
})
# Options after which the rest is a command line of its own, not an argument naming a script.
_INLINE = frozenset({"-c", "-e", "-ec", "-enc", "-com", "-command", "-encodedcommand", "-m", "/c", "/k"})
# Options that take a value the interpreter does not run, such as PowerShell's execution policy.
_VALUES = frozenset({"-executionpolicy", "-ep", "-windowstyle", "-version", "-inputformat", "-outputformat"})


def _bare(word: str) -> str:
    return word.strip("\"'")


def _leaf(word: str) -> str:
    """The last component of a path as a command writes it, POSIX or Windows."""
    return _SEPARATORS.split(word.rstrip("\\/"))[-1]


def _script(word: str) -> str | None:
    """The path a word names, when it is a script a command would run by its suffix."""
    bare = _bare(word)
    if not bare or len(bare) > 256 or not _PATH.fullmatch(bare):
        return None
    head = bare.split(" ", 1)[0]
    if " " in bare and not any(char in head for char in "./\\"):
        return None  # A command line quoted as one word, not a quoted path with a space in it.
    return bare if Path(_leaf(bare)).suffix.lower() in _SCRIPTS else None


def _operands(words: Sequence[str]) -> list[str]:
    """Every operand of an interpreter that names a script, up to the point the rest is a command line."""
    found: list[str] = []
    index = 0
    while index < len(words):
        word = _bare(words[index])
        index += 1
        if word.startswith(("-", "/")):
            option = word.lower()
            if option in _INLINE:
                rest = [item for item in map(_bare, words[index:]) if item]
                script = _script(rest[0]) if len(rest) == 1 else None
                return [*found, script] if script else found
            if option in _VALUES:
                index += 1
            continue
        if (script := _script(word)) is not None:
            found.append(script)
    return found


def references(segments: Iterable[Sequence[str]]) -> list[str]:
    """Every path in a hook command that names a script the command would run."""
    found: list[str] = []
    for words in segments:
        if not words:
            continue
        program = _bare(words[0])
        if (script := _script(program)) is not None:
            found.append(script)
        elif _leaf(program).lower() in _INTERPRETERS:
            found += _operands(words[1:])
    return sorted(set(found))


def _shown(parts: Sequence[str]) -> str:
    """A script's path as the report shows it: each component either plain or a stand-in."""
    return "/".join(sanitize.component(part) for part in parts)


def _finding(client: str, scope: str, root_label: str, source: str, shown: str, severity: str,
             rules_hit: list[str], line: int) -> Finding:
    return Finding(
        finding_id=make_finding_id("discover_config", RULE, f"{source}:script:{shown}"),
        rule_id=RULE, source="discover_config", evidence_level="clue", severity=severity,
        title=RULE_INFO[0], summary=f"Hook '{source}' runs '{shown}', whose text raises {', '.join(rules_hit)}.",
        owasp_asi=["ASI05"], channel="static", location=FindingLocation(kind="config", path=source),
        evidence=[f"script={shown}", f"line={line}", f"rules={','.join(rules_hit)}"],
        metadata={"client": client, "scope": scope, "root": root_label, "pointer": f"script:{shown}"},
    )


def _missed(state: _State, shown: str, reason: str, *, incomplete: bool = False) -> None:
    """Record a named script that was not read, and why in one fixed word."""
    state.incomplete = state.incomplete or incomplete or reason == "too-large"
    state.not_scanned.append({"source": shown, "pointer": "", "reason": reason})


def scan(state: _State, root: Root, *, client: str, scope: str, source: str,
         segments: Iterable[Sequence[str]]) -> list[Finding]:
    """One finding per referenced script whose text the static rules flag with anything at all."""
    if root.scope != PROJECT:
        return []  # A project script is only known to be in the project when the root is the project.
    rules = load_rules()
    findings: list[Finding] = []
    for token in references(segments):
        parts = [part for part in _SEPARATORS.split(token) if part and part != "."]
        shown = _shown(parts)
        if not parts or any(part in _UNREADABLE or part.lower().startswith(".env") for part in parts):
            continue  # A build directory or a dotenv file is never read, whichever way it is reached.
        try:
            data = read_config(root, parts, MAX_FILE)
        except Rejected as error:
            _missed(state, shown, error.reason)
            continue
        except OSError as error:
            _missed(state, shown, sanitize.failure_class(error))
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            _missed(state, shown, "not-utf8")
            continue
        found, _partial, limits = scan_text_with_limits(shown, text, rules, Path(_leaf(token)).suffix.lower(),
                                                        exceed="stop")
        if limits:
            # The script's own budget was hit: what it produced is kept, and the coverage says so.
            _missed(state, shown, next(iter(limits.values())), incomplete=True)
        if not found:
            continue
        severity = max((item.severity for item in found), key=_LEVELS.index)
        first = min(found, key=lambda item: (item.location.start_line, item.rule_id))
        findings.append(_finding(client, scope, root.label, source, shown, severity,
                                 sorted({item.rule_id for item in found}), first.location.start_line))
    return findings
