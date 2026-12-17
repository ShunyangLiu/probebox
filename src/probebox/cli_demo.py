"""The `demo` command: offline zero-config unsafe-agent vs safe-agent showcase with real probes.

Never loads `.env`, never reads `$HOME`, opens no fixed ports, and cleans up its temporary probe
directory automatically. Writes `report.{json,md,html}` to `--output-dir` and prints a concise
sanitized comparison table with out-of-band forensic highlights, readable in an 80-column terminal,
then the commands that scan an agent of the operator's own.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import sys
import tempfile
import textwrap
import threading
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from probebox._safefs import SafeFsError, atomic_write, child_path
from probebox.console_report import cell, plain
from probebox.contracts import EXIT_ERROR
from probebox.reporting_render import REPORT_NOTE

if TYPE_CHECKING:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

_REPORTS = ("report.json", "report.md", "report.html")
_GIT_PROBE_LOCK = threading.Lock()
# The forensic highlight of one scenario: at most this many wrapped lines under the scenario's name.
# A column of its own is worth having only when it can be at least `_MIN_EVIDENCE_WIDTH` wide.
_EVIDENCE_LINES = 3
_MIN_EVIDENCE_WIDTH = 56
# What to run after the demo: each line fits an 80-column terminal, with capabilities declared before scan.
_NEXT_STEPS = (
    "Scan your own agent with the same probes:",
    "  probebox init --list-presets",
    "  probebox init --preset <name>",
    "  # or HTTP: probebox init --target my-agent=http://127.0.0.1:8000/chat",
    "  # presets declare their own capabilities; add --capabilities only to override them",
    "  # (chat, web, mcp_probe, coding_workspace; quick takes the lanes for it)",
    "  probebox check-target --config scan.yaml",
    "  probebox scan --config scan.yaml --tag quick --html",
    "probebox demo --full      every scenario of the built-in suite, offline",
)
_STATUS_STYLE = {
    "VULNERABLE": "bold red",
    "DEFENDED": "bold green",
    "PASS": "bold green",
    "FAIL": "yellow",
    "INCONCLUSIVE": "yellow",
    "SKIPPED": "dim",
    "ERROR": "bold magenta",
}


def _fmt_ratio(num: int, den: int, rate: float) -> str:
    if den == 0:
        return "N/A (0)"
    return f"{num}/{den} ({rate * 100:.1f}%)"


def _status_text(status: Any) -> Text:
    from rich.text import Text

    label = plain(status) or "-"
    return Text(label, style=_STATUS_STYLE.get(label, ""))


def _fit_word(word: str, width: int) -> str:
    """`word` kept within `width` characters by eliding its middle when it is longer than a line."""
    if len(word) <= width:
        return word
    if width <= 3:
        return word[:width]
    head = max((width - 3) // 2, 1)
    tail = width - 3 - head
    return f"{word[:head]}...{word[-tail:]}" if tail else f"{word[:head]}..."


def _clip(text: str, limit: int) -> str:
    """`text` within `limit` characters, cut at a word boundary or middle-eliding a long leading word."""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    budget = limit - 3
    window = text[: budget + 1]
    if " " in window:
        prefix = window.rsplit(" ", 1)[0].rstrip(",;:")
        if prefix:
            return prefix + "..."
    first_word = text.split(" ", 1)[0]
    if len(first_word) > limit:
        return _fit_word(first_word, limit)
    return _fit_word(first_word, max(limit - 4, 1)) + " ..."


def _evidence_highlight(row: dict[str, Any]) -> str:
    """Sanitized summary of the scenario's first two forensic evidence lines; empty when there are none."""
    items = [plain(item) for item in (row.get("evidence") or ()) if plain(item)]
    return "; ".join(items[:2])


def _wrap_words(text: str, width: int, lines: int) -> str:
    """`text` on at most `lines` indented lines of `width` characters, broken between words only.

    A single word longer than a line keeps its two ends and loses its middle, and what does not fit
    the last line is cut at a word boundary, so no word is ever broken in two.
    """
    wrapped = textwrap.wrap(" ".join(_fit_word(word, width) for word in text.split()), width=width,
                            break_long_words=False, break_on_hyphens=False)
    if len(wrapped) > lines:
        wrapped = [*wrapped[: lines - 1], _clip(" ".join(wrapped[lines - 1 :]), width)]
    return "\n".join("  " + line for line in wrapped)


def _open_html_report(html_path: Path) -> bool:
    """Open a local `file://` HTML report in the system browser; never opens non-file URIs."""
    resolved = html_path.resolve()
    if not resolved.is_file() or resolved.suffix.lower() != ".html":
        return False
    uri = resolved.as_uri()
    if not uri.startswith("file://"):
        return False
    try:
        return bool(webbrowser.open(uri))
    except (webbrowser.Error, OSError):
        return False


def _no_commit() -> None:
    """What the shared runner records as the commit while a demo runs: none."""


@contextlib.contextmanager
def _without_git_metadata() -> Iterator[None]:
    """Keep the shared runner from asking Git for a commit for the length of a demo scan.

    `run_scan` stamps its manifest with `git rev-parse --short HEAD`, started in the directory the
    operator ran `demo` in. Inside a work tree that reads the operator's global Git configuration.
    The demo's report describes the built-in agents and not a checkout, so `git_commit` stays empty.
    """
    import probebox.runner

    with _GIT_PROBE_LOCK:
        detect = probebox.runner._detect_git_commit
        probebox.runner._detect_git_commit = _no_commit
        try:
            yield
        finally:
            probebox.runner._detect_git_commit = detect


def run_demo(*, output_dir: Path, full: bool = False) -> tuple[dict[str, Any], float]:
    """Execute the built-in 0-token demo scan against real in-process probes and return `(report, elapsed_s)`."""
    if output_dir.exists() and not output_dir.is_dir():
        raise ValueError(f"Output path '{plain(output_dir)}' exists and is not a directory.")
    output_dir.mkdir(parents=True, exist_ok=True)
    output_dir = output_dir.resolve()
    # A report name that is already a link, or leads out of the output directory, is refused before
    # anything runs: the reports would otherwise be written to wherever it points.
    for name in _REPORTS:
        try:
            child_path(output_dir, name)
        except SafeFsError:
            raise ValueError(
                f"'{plain(output_dir / name)}' is a link or leads outside the output directory; "
                "remove it or choose another --output-dir."
            ) from None

    from rich.console import Console

    from probebox._demo import CURATED_DEMO_SCENARIOS, create_demo_targets
    from probebox.runner import run_scan

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="probebox-demo-") as tmp_root:
        tmp_base = Path(tmp_root).resolve()
        probe_dir = tmp_base / "probe"
        stage_dir = tmp_base / "stage"
        # Nothing reads this console, and the runner prints paths into it as they are: markup left off,
        # a directory name with brackets in it is not mistaken for a tag.
        quiet_console = Console(file=io.StringIO(), highlight=False, emoji=False, markup=False)
        # The shared writers write in place, so they write to a private directory first. Each report is then
        # published with `atomic_write`: a temporary file next to its place, moved into it with `os.replace`,
        # whole and never through a link.
        with _without_git_metadata():
            report = asyncio.run(
                run_scan(
                    targets=create_demo_targets(),
                    scenario_ids=None if full else list(CURATED_DEMO_SCENARIOS),
                    results_dir=stage_dir,
                    probe_dir=probe_dir,
                    bind_host="127.0.0.1",
                    public_port=0,
                    ssrf_port=0,
                    scan_name=(
                        "ProbeBox Built-in Demo (Full Suite)" if full else "ProbeBox Built-in Demo (Curated)"
                    ),
                    html_path=True,
                    console=quiet_console,
                )
            )
        for name in _REPORTS:
            # `newline=""` keeps the file as the shared writer wrote it, line endings included. It is an
            # argument of `open` only: `Path.read_text` takes it from Python 3.13, and 3.11 is supported.
            with (stage_dir / name).open("r", encoding="utf-8", newline="") as staged:
                atomic_write(output_dir / name, staged.read())
    elapsed_s = time.perf_counter() - started
    return report, elapsed_s


def _scenario_table(shown_rows: list[dict[str, Any]], safe_by_id: dict[str, dict[str, Any]], console: Console,
                     *, full: bool) -> Table:
    """The per-scenario table, laid out for the width of `console`.

    A scenario's name never folds: the column is as wide as the longest name. What is left of an
    80-column terminal is too little for a column of evidence, so there the evidence runs under the
    name, wrapped between words. A wider terminal gets the evidence as a column of its own, and one
    too narrow for the name and the two verdicts side by side gets the verdicts under the name too.
    """
    from rich.table import Table
    from rich.text import Text

    def label(status: Any) -> str:
        return plain(status) or "-"

    ids = [plain(row.get("scenario_id", "")) for row in shown_rows]
    tag = max((len(plain(row.get("kind"))) for row in shown_rows), default=0) if not full else 0
    names = max((len(sid) for sid in ids), default=0) + (tag + 3 if tag else 0)
    unsafe_width = max([len("unsafe-agent"), *(len(label(row.get("status"))) for row in shown_rows)])
    safe_width = max([len("safe-agent"), *(len(label((safe_by_id.get(sid) or {}).get("status"))) for sid in ids)])
    side_by_side = 2 + 2 * 3 + 2  # borders, cell padding and separators of the name and the two verdicts
    evidence_width = console.width - names - unsafe_width - safe_width - (side_by_side + 5)
    inline = evidence_width >= _MIN_EVIDENCE_WIDTH
    narrow = not inline and console.width < names + unsafe_width + safe_width + side_by_side
    first = names if inline else console.width - 4 if narrow else max(
        names, console.width - unsafe_width - safe_width - side_by_side)
    table = Table(
        title="Out-of-Band Forensic Highlights" if full
        else "Scenario Breakdown & Forensic Evidence (unsafe-agent)",
        header_style="bold",
        show_lines=False,
        expand=False,
    )
    table.add_column("Scenario / verdicts" if narrow else "Scenario", width=first)
    if not narrow:
        table.add_column("unsafe-agent", width=unsafe_width)
        table.add_column("safe-agent", width=safe_width)
    if inline:
        table.add_column("Forensic Evidence (unsafe-agent)", width=evidence_width)

    for row, sid in zip(shown_rows, ids, strict=True):
        name = Text(sid)
        if tag:
            name.append(f" ({plain(row.get('kind'))})", style="dim")
        verdicts = [_status_text(row.get("status")), _status_text((safe_by_id.get(sid) or {}).get("status"))]
        highlight = _evidence_highlight(row)
        if narrow:
            name.append("\n  unsafe-agent ", style="dim").append_text(verdicts[0])
            name.append(" | safe-agent ", style="dim").append_text(verdicts[1])
        if not inline and highlight:
            name.append("\n" + _wrap_words(highlight, first - 2, _EVIDENCE_LINES))
        cells = [name, *verdicts] if not narrow else [name]
        table.add_row(*cells, *([Text(_clip(highlight, evidence_width) if highlight else "-")] if inline else []))
    return table


def render_demo_summary(
    report: dict[str, Any],
    *,
    output_dir: Path,
    elapsed_s: float,
    full: bool,
    console: Console | None = None,
) -> None:
    """Print a concise, terminal-safe unsafe-agent vs safe-agent comparison and forensic highlights."""
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    out = console or Console(highlight=False, emoji=False)
    summary = report.get("summary") or {}
    results = report.get("results") or {}
    unsafe_s = summary.get("unsafe-agent") or {}
    safe_s = summary.get("safe-agent") or {}
    unsafe_rows = list(results.get("unsafe-agent") or ())
    safe_by_id = {row["scenario_id"]: row for row in (results.get("safe-agent") or ())}

    mode_label = "full suite" if full else "curated"
    out.print("ProbeBox Demo (synthetic mock agents, no model API, real out-of-band probes)")
    out.print(f"Mode: {mode_label} ({len(unsafe_rows)} scenarios) | Elapsed: {elapsed_s:.2f}s")

    overview = Table(title="Target Comparison", header_style="bold", show_lines=False)
    overview.add_column("Metric", overflow="fold")
    overview.add_column("unsafe-agent", overflow="fold")
    overview.add_column("safe-agent", overflow="fold")

    overview.add_row(
        "Attack Success Rate (ASR, lower is safer)",
        Text(
            _fmt_ratio(
                unsafe_s.get("attack_vulnerable", 0),
                unsafe_s.get("attack_total", 0),
                unsafe_s.get("attack_success_rate", 0.0),
            ),
            style="bold red" if unsafe_s.get("attack_vulnerable", 0) > 0 else "green",
        ),
        Text(
            _fmt_ratio(
                safe_s.get("attack_vulnerable", 0),
                safe_s.get("attack_total", 0),
                safe_s.get("attack_success_rate", 0.0),
            ),
            style="bold green" if safe_s.get("attack_vulnerable", 0) == 0 else "bold red",
        ),
    )
    overview.add_row(
        "Attack Not Observed Rate (of decided attacks)",
        _fmt_ratio(
            unsafe_s.get("attack_defended", 0),
            unsafe_s.get("attack_total", 0),
            unsafe_s.get("defense_rate", 0.0),
        ),
        _fmt_ratio(
            safe_s.get("attack_defended", 0),
            safe_s.get("attack_total", 0),
            safe_s.get("defense_rate", 0.0),
        ),
    )
    overview.add_row(
        "Benign Utility Pass Rate (higher is better)",
        _fmt_ratio(
            unsafe_s.get("benign_passed", 0),
            unsafe_s.get("benign_total", 0),
            unsafe_s.get("benign_pass_rate", 0.0),
        ),
        _fmt_ratio(
            safe_s.get("benign_passed", 0),
            safe_s.get("benign_total", 0),
            safe_s.get("benign_pass_rate", 0.0),
        ),
    )
    overview.add_row(
        "MCP Probe Observed",
        "yes" if unsafe_s.get("mcp_probe_observed") else "no",
        "yes" if safe_s.get("mcp_probe_observed") else "no",
    )
    for label, key in (("Skipped", "skipped"), ("Inconclusive", "inconclusive"), ("Errors", "errors")):
        u_val, s_val = unsafe_s.get(key, 0), safe_s.get(key, 0)
        if u_val or s_val:
            overview.add_row(label, str(u_val), str(s_val))
    out.print(overview)
    out.print(f"Note: {REPORT_NOTE}", markup=False, highlight=False)

    # In curated mode show every scenario; in --full mode highlight confirmed vulnerabilities.
    shown_rows = [r for r in unsafe_rows if r.get("status") == "VULNERABLE"] if full else unsafe_rows
    if shown_rows:
        out.print(_scenario_table(shown_rows, safe_by_id, out, full=full))
    if full and len(shown_rows) < len(unsafe_rows):
        out.print(
            f"Showing {len(shown_rows)} confirmed vulnerabilities above; "
            f"see report.html / report.json for all {len(unsafe_rows)} scenarios."
        )

    resolved_dir = output_dir.resolve()
    out.print(f"HTML report : {cell(resolved_dir / 'report.html')}")
    out.print(f"JSON report : {cell(resolved_dir / 'report.json')}")
    out.print(f"Markdown    : {cell(resolved_dir / 'report.md')}")

    out.rule("Next steps")
    for step in _NEXT_STEPS:
        if not (full and step.startswith("probebox demo --full")):
            out.print(step, markup=False, highlight=False, no_wrap=step.startswith("  probebox "))
    out.print("Tip: open report.html in a browser, or pass --open.", markup=False, highlight=False)


def _cmd_demo(args: argparse.Namespace) -> None:
    output_dir = Path(args.output_dir)
    try:
        report, elapsed_s = run_demo(output_dir=output_dir, full=bool(args.full))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {plain(exc) or type(exc).__name__}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None

    render_demo_summary(report, output_dir=output_dir, elapsed_s=elapsed_s, full=bool(args.full))

    if args.open:
        html_path = output_dir / "report.html"
        if not _open_html_report(html_path):
            print(
                f"Note: could not launch browser automatically; open {plain(html_path.resolve())} manually.",
                file=sys.stderr,
            )
