"""Retest command and shell-quoting helpers shared by HTML, JUnit, and CI summaries."""

from __future__ import annotations

import re
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from probebox.probes.constants import DEFAULT_SUITE_PATH

_INVISIBLE = re.compile(
    "[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f"
    "\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u206f\\ufeff]"
)
_WINDOWS_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_SHELL_LABELS = {"posix": "POSIX sh / bash / zsh", "cmd": "Windows cmd.exe"}
_CONTROL_NOTE = "Any linked control scenario runs automatically alongside it."


def plain(value: Any, limit: int | None = None) -> str:
    """`value` as inert text: invisible characters dropped, optionally bounded with an ellipsis."""
    text = _INVISIBLE.sub("", "" if value is None else str(value))
    if limit is not None and len(text) > limit:
        text = text[: max(limit - 3, 0)] + "..."
    return text


def _cmd_arg(value: Any) -> str:
    """Single-line plain command argument with embedded line breaks collapsed."""
    return re.sub(r"[\r\n]+", " ", plain(value))


def _quote_cmd(part: str) -> str:
    """Quote one argument for Windows `cmd.exe` (CommandLineToArgvW double-quoting)."""
    if part and not re.search(r'[\s"&|<>()^%!]', part):
        return part
    escaped = re.sub(r'(\\*)("|\Z)', lambda m: m.group(1) * 2 + (r'\"' if m.group(2) else ""), part)
    return f'"{escaped}"'


def _quote(part: str, *, shell: str = "posix") -> str:
    """Quote one argument for the named shell (`posix` via `shlex.quote`, or `cmd` for Windows `cmd.exe`)."""
    return _quote_cmd(part) if shell == "cmd" else shlex.quote(part)


def _detect_shell(report: Mapping[str, Any], paths: tuple[str, ...]) -> str:
    """Pick `cmd` when the report carries Windows paths, else `posix`."""
    obs = report.get("observability") or {}
    mcp_path = _cmd_arg(obs.get("mcp_config_path") or "") if isinstance(obs, Mapping) else ""
    for path in (*paths, mcp_path):
        if path and (_WINDOWS_PATH.match(path) or ("\\" in path and "/" not in path)):
            return "cmd"
    return "posix"


def _is_demo_report(report: Mapping[str, Any]) -> bool:
    """Whether every target recorded in the report's manifest is a built-in demo agent."""
    manifest = report.get("manifest") or {}
    targets = [entry for entry in (manifest.get("targets") or []) if isinstance(entry, Mapping)]
    return bool(targets) and all(
        entry.get("adapter") == "DemoTargetAdapter" or entry.get("protocol") == "inprocess-demo"
        for entry in targets
    )


def _ran_builtin_suite(manifest: Mapping[str, Any], suite_path: str) -> bool:
    """Whether the report ran the built-in suite, which a retest needs no `--suite` to name."""
    if "suite_is_builtin" in manifest:
        return manifest["suite_is_builtin"] is True
    if suite_path.replace("\\", "/").endswith("/probebox/scenarios/suite.yaml"):
        return True
    try:
        return Path(suite_path).is_absolute() and Path(suite_path).resolve() == DEFAULT_SUITE_PATH.resolve()
    except OSError:
        return False


def retest_spec(report: Mapping[str, Any], scenario_id: str, *, shell: str | None = None) -> dict[str, str]:
    """Retest command (or fill-in template) for one scenario, with its shell label and guidance."""
    manifest = report.get("manifest") or {}
    raw_config = manifest.get("config_path")
    config_path = _cmd_arg(raw_config).strip() if isinstance(raw_config, str) else ""
    suite_path = _cmd_arg(manifest.get("suite_path") or "")
    resolved_shell = shell if shell in _SHELL_LABELS else _detect_shell(report, (config_path, suite_path))
    shell_label = _SHELL_LABELS[resolved_shell]

    recorded = {"config_path": config_path, "suite_path": suite_path}
    shown = manifest.get("shown_by_name")
    by_name = [key for key in recorded if key in (shown if isinstance(shown, list) else []) and recorded[key]]
    # Shown by its file name alone, a path is asked for: `<path/to/…>` stands in for the one the scan was given.
    given = recorded | {key: f"<path/to/{recorded[key]}>" for key in by_name}

    parts = ["probebox", "scan", "--config", given["config_path"] or "<scan.yaml>", "--scenario", _cmd_arg(scenario_id)]
    if suite_path and not _ran_builtin_suite(manifest, suite_path):
        parts += ["--suite", given["suite_path"]]
    strategy = _cmd_arg(manifest.get("strategy") or "baseline") or "baseline"
    if strategy == "adaptive":
        parts.append("--adaptive")
    elif strategy != "baseline":
        parts += ["--strategy", strategy]
    command = " ".join(_quote(part, shell=resolved_shell) for part in parts)

    if by_name:
        named = {"config_path": "the configuration", "suite_path": "the suite"}
        several = len(by_name) > 1
        label = f"Retest template ({shell_label})"
        hint = (
            f"Template — {' and '.join(named[key] for key in by_name)} {'were' if several else 'was'} outside the "
            f"working directory the scan ran in, so the report shows {'each' if several else 'it'} by its file name "
            f"alone. Replace {' and '.join(given[key] for key in by_name)} with the path{'s' if several else ''} the "
            f"scan was given. {_CONTROL_NOTE}"
        )
    elif config_path:
        label = f"Retest command ({shell_label})"
        hint = f"Uses the recorded config file. {_CONTROL_NOTE}"
    elif _is_demo_report(report):
        label = f"Retest template ({shell_label})"
        hint = (
            "Template — probebox demo creates no scan.yaml. Replace <scan.yaml> with your config file, "
            "or swap --config ... for --target <spec> (run probebox demo to repeat the built-in demo). "
            f"{_CONTROL_NOTE}"
        )
    else:
        label = f"Retest template ({shell_label})"
        hint = (
            "Template — target source is not recorded in this report. Replace <scan.yaml> with the config "
            "file your scan used, or swap --config ... for your original --target <spec> option(s). "
            f"{_CONTROL_NOTE}"
        )
    return {"command": command, "label": label, "hint": hint, "shell": resolved_shell}


def short_retest_hint(spec: Mapping[str, str]) -> str:
    """One short line for the report's retest bar; the full guidance stays in `spec["hint"]`."""
    if spec["label"].startswith("Retest command"):
        return "Uses the recorded config; linked control scenarios run alongside."
    return "Template — fill in the placeholders; linked controls run alongside."


def retest_command(report: Mapping[str, Any], scenario_id: str, *, shell: str | None = None) -> str:
    """The retest command or template string for `scenario_id` under `shell` (auto-detected by default)."""
    return retest_spec(report, scenario_id, shell=shell)["command"]
