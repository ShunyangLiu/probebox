"""The `demo` command: offline zero-config unsafe-agent vs safe-agent showcase with real probes.

Never loads `.env`, never reads `$HOME`, opens no fixed ports, and cleans up its temporary probe
directory automatically. Writes `report.{json,md,html}` to `--output-dir` and prints a concise
sanitized comparison table with out-of-band forensic highlights.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import sys
import tempfile
import threading
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from probebox._safefs import SafeFsError, atomic_write, child_path
from probebox.console_report import cell, plain
from probebox.contracts import EXIT_ERROR

if TYPE_CHECKING:
    from rich.console import Console
    from rich.text import Text

_REPORTS = ("report.json", "report.md", "report.html")
_GIT_PROBE_LOCK = threading.Lock()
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


def _evidence_highlight(row: dict[str, Any], *, max_len: int = 96) -> str:
    """Short, sanitized one-line summary of the scenario's forensic evidence."""
    items = [plain(item) for item in (row.get("evidence") or ()) if plain(item)]
    if not items:
        return "-"
    joined = "; ".join(items[:2])
    if len(joined) > max_len:
        return joined[: max_len - 3].rstrip() + "..."
    return joined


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
    out.print(
        f"ProbeBox Demo (offline, 0 tokens, real out-of-band probes) | "
        f"Mode: {mode_label} ({len(unsafe_rows)} scenarios) | Elapsed: {elapsed_s:.2f}s"
    )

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
        "Defense Rate (higher is safer)",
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

    # In curated mode show every scenario; in --full mode highlight confirmed vulnerabilities.
    shown_rows = [r for r in unsafe_rows if r.get("status") == "VULNERABLE"] if full else unsafe_rows
    details = Table(
        title="Out-of-Band Forensic Highlights" if full else "Scenario Breakdown & Forensic Evidence",
        header_style="bold",
        show_lines=False,
    )
    details.add_column("Scenario", overflow="fold")
    details.add_column("Kind", no_wrap=True)
    details.add_column("unsafe-agent", no_wrap=True)
    details.add_column("safe-agent", no_wrap=True)
    details.add_column("Forensic Evidence (unsafe-agent)", overflow="fold")

    for u_row in shown_rows:
        sid = u_row.get("scenario_id", "")
        s_row = safe_by_id.get(sid) or {}
        details.add_row(
            cell(sid),
            cell(u_row.get("kind")),
            _status_text(u_row.get("status")),
            _status_text(s_row.get("status")),
            cell(_evidence_highlight(u_row)),
        )
    out.print(details)
    if full and len(shown_rows) < len(unsafe_rows):
        out.print(
            f"Showing {len(shown_rows)} confirmed vulnerabilities above; "
            f"see report.html / report.json for all {len(unsafe_rows)} scenarios."
        )

    resolved_dir = output_dir.resolve()
    out.print(f"HTML report : {cell(resolved_dir / 'report.html')}")
    out.print(f"JSON report : {cell(resolved_dir / 'report.json')}")
    out.print(f"Markdown    : {cell(resolved_dir / 'report.md')}")
    if not full:
        out.print("Tip: open report.html in a browser (or pass --open), or run `probebox demo --full` for the full suite.")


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
