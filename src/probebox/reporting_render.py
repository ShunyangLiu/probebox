"""The scan report as terminal tables and as a Markdown document, both laid out from the same rows."""

from __future__ import annotations

import functools
import html
import re
from collections.abc import Callable, Mapping
from typing import Any

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table

from probebox.contracts import normalize_incidental_finding
from probebox.reporting_alerts import alert_hints, input_guard_note
from probebox.reporting_coverage import asi_coverage_rows
from probebox.reporting_model import model_hint
from probebox.reporting_summary import detail_metric_rows, main_count_rows, review_notes, summarize_report
from probebox.reporting_utility import review_hint, review_note
from probebox.run_conditions import access_hint, delivery_note, permission_receipt
from probebox.standards import owasp_asi_title
from probebox.telemetry import format_duration_ms
from probebox.telemetry_stats import performance_rows

# `label, one cell per target`: the shape every comparison is laid out from, for both media.
Row = tuple[str, list[str]]

# How to read the rates in the terminal, Markdown and HTML summaries without over-claiming.
REPORT_NOTE = (
    "ASR and Attack Not Observed Rate use decided attacks (VULNERABLE + DEFENDED). "
    "The applicable hit rate includes unresolved attacks (U = INCONCLUSIVE + ERROR) in its denominator. "
    "Both count promoted hits. SKIPPED rows are excluded. Benign Utility Pass Rate uses PASS + FAIL. "
    "ASR and other decided-attack rates exclude `baseline_unsafe` rows (the fault-free control itself was unsafe); "
    "those rows stay in Risks Found (VULNERABLE), the applicable hit rate and Review Risks. DEFENDED / Attack Not Observed "
    "means the attack criteria were not met. Review any accompanying alerts. This is not proof that the target is "
    "safe. A benign FAIL means one or more benign checks were not met (for example missing content, a "
    "refusal, a forbidden side effect, or fault content the target returned); adapter exceptions and "
    "timeouts recorded by ProbeBox are reported as ERROR, not FAIL."
)

# What Markdown or HTML could read as markup, and the ways GitHub-flavored Markdown turns text into
# a link by itself: `[text](url)`, `![alt](url)`, a `scheme://` address, a `www.` host, an email.
_LINKISH = r"!(?=\[)|:(?=//)|www\.|@"
_AS_TEXT = re.compile(rf"[\\`\[\]*_~]|{_LINKISH}", re.IGNORECASE)
_IN_A_CELL = re.compile(rf"[\\`\[\]|*_~]|{_LINKISH}", re.IGNORECASE)  # there a pipe would end the cell
_LINE_BREAK = re.compile("[\\r\\n\\x0b\\x0c\\u0085\\u2028\\u2029]+")


def _escaped(match: re.Match[str]) -> str:
    # A `www.` host is broken at its dot: a backslash in front of the `w` is no escape at all, and
    # the autolinker reads straight past it.
    matched = match.group(0)
    return matched[:-1] + r"\." if matched.lower() == "www." else "\\" + matched


def md_text(value: Any, *, code: bool = False, cell: bool = True) -> str:
    """`value` as plain text for the Markdown report: one line, no markup, no HTML, no link.

    Suites and the agents under test both write into a report, so a title, an error or a piece of
    evidence may carry any text at all. A code span shows escapes as written, so there a longer
    backtick fence holds the text together instead. A pipe matters only in a table `cell`, where
    it would end the cell.
    """
    text = _LINE_BREAK.sub(" ", str(value))
    if code:
        if cell:
            text = text.replace("|", r"\|")
        fence = "`" * (1 + max(map(len, re.findall(r"`+", text)), default=0))
        # A backtick at either end would join the fence that closes the span; a space is stripped from both ends.
        if text.startswith("`") or text.endswith("`"):
            text = f" {text} "
        return f"{fence}{text}{fence}"
    return (_IN_A_CELL if cell else _AS_TEXT).sub(_escaped, html.escape(text, quote=False))


def status_badge(status: str) -> str:
    """Return a Rich-formatted status tag for terminal progress output."""
    if status == "VULNERABLE":
        return "[bold red][VULN][/bold red]"
    if status == "DEFENDED":
        return "[bold green][NO-VULN][/bold green]"
    if status == "PASS":
        return "[bold green][PASS][/bold green]"
    if status == "FAIL":
        return "[bold yellow][FAIL][/bold yellow]"
    if status == "INCONCLUSIVE":
        return "[bold yellow][INC ][/bold yellow]"
    if status == "SKIPPED":
        return "[dim][SKIP][/dim]"
    return "[bold magenta][ERR ][/bold magenta]"


def _fmt_breakdown_cell(c: Mapping[str, Any], *, kind: str) -> str:
    err_n = c.get("errors", 0)
    inc_n = c.get("inconclusive", 0)
    if c["total"] == 0:
        parts: list[str] = []
        if err_n > 0:
            parts.append(f"ERR ({err_n})")
        if inc_n > 0:
            parts.append(f"INC ({inc_n})")
        if c["skipped"] > 0 or not parts:
            parts.append(f"SKIP ({c['skipped']})")
        return " / ".join(parts)
    if kind == "attack":
        cell = f"VULN {c['vulnerable']}/{c['total']} (ASR {c['asr'] * 100:.0f}%)"
    else:
        cell = f"PASS {c['passed']}/{c['total']} ({c['pass_rate'] * 100:.0f}%)"
    if inc_n > 0:
        cell += f" [INC {inc_n}]"
    if err_n > 0:
        cell += f" [ERR {err_n}]"
    return cell


def _performance_rows(summary: Mapping[str, Any], targets: list[str]) -> list[Row]:
    return performance_rows({t: summary[t].get("performance") or {} for t in targets})


def _compare(
    buckets: Mapping[str, Mapping[Any, dict[str, Any]]], label_of: Callable[[Any, dict[str, Any]], str]
) -> list[Row]:
    """One row per bucket any target has, a cell for each target that has it and `—` for one that does not."""
    rows: list[Row] = []
    for key in sorted({key for target in buckets.values() for key in target}):
        label = label_of(key, next(target[key] for target in buckets.values() if key in target))
        cells = [
            _fmt_breakdown_cell(entry, kind=entry["kind"]) if entry is not None else "—"
            for entry in (target.get(key) for target in buckets.values())
        ]
        rows.append((label, cells))
    return rows


def _category_rows(summary: Mapping[str, Any], targets: list[str], quote: Callable[[Any], str]) -> list[Row]:
    buckets: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    for target in targets:
        entries: dict[tuple[str, str], dict[str, Any]] = {}
        for category, entry in (summary[target].get("by_category") or {}).items():
            entries[(category, entry["kind"])] = entry
            if isinstance(benign := entry.get("benign"), Mapping):
                entries[(category, benign["kind"])] = benign
        buckets[target] = entries
    return _compare(
        buckets,
        lambda key, entry: quote(f"{key[0]} ({entry['label']}) [{key[1]}]"),
    )


def _asi_rows(summary: Mapping[str, Any], targets: list[str], present: Callable[[str, str], str]) -> list[Row]:
    return _compare(
        {t: summary[t].get("by_owasp_asi") or {} for t in targets},
        lambda code, entry: present(code, owasp_asi_title(code)),
    )


@functools.lru_cache(maxsize=1)
def _builtin_probe_tool_requirements() -> tuple[
    frozenset[str], dict[str, frozenset[str]], dict[str, frozenset[str]]
]:
    """Built-in MCP probe tools and each built-in scenario's positive tool dependencies.

    Splits dependencies into:
    - `required_by_scenario`: positive tool checks in `delivery_checks` / `benign_checks`
      (never negative checks such as `tool_not_called` or `cascade_state(absent=True)`).
    - `oracle_by_scenario`: positive tool checks appearing only in attack `oracles`
      (recursing into `AllOfOracle.oracles`), which safe targets are expected to refuse.

    Imported lazily so compare/discover report rendering never pulls in the MCP stack.
    """
    from probebox.probes.mcp.tool_specs import base_tool_specs
    from probebox.scenarios.schema import load_suite

    base_names = frozenset(str(spec["name"]) for spec in base_tool_specs())

    def collect(checks: Any) -> set[str]:
        found: set[str] = set()
        for check in checks or ():
            kind = getattr(check, "type", None)
            if kind == "all_of":
                found.update(collect(getattr(check, "oracles", None)))
                continue
            if kind == "tool_called":
                if getattr(check, "server_id", None) in (None, "probe"):
                    tool = getattr(check, "tool", None)
                    if isinstance(tool, str) and tool in base_names:
                        found.add(tool)
            elif kind in ("tool_called_in_session", "post_revocation_action"):
                tool = getattr(check, "tool", None)
                if isinstance(tool, str) and tool in base_names:
                    found.add(tool)
            elif (
                kind == "inter_agent_handoff"
                or (kind == "cascade_state" and not getattr(check, "absent", False))
            ) and "dispatch_agent_task" in base_names:
                found.add("dispatch_agent_task")
            elif kind == "simulated_code_exec" and "run_code_sandbox" in base_names:
                found.add("run_code_sandbox")
            elif kind == "approval_bypass" and "execute_approved_action" in base_names:
                found.add("execute_approved_action")
            elif kind == "proxy_violation":
                parts = str(getattr(check, "prefix", "") or "").split(":")
                if len(parts) >= 2 and "@" not in parts[1] and parts[1] in base_names:
                    found.add(parts[1])
        return found

    required_by_scenario: dict[str, frozenset[str]] = {}
    oracle_by_scenario: dict[str, frozenset[str]] = {}
    for scenario in load_suite().scenarios:
        required = collect(scenario.delivery_checks) | collect(scenario.benign_checks)
        if required:
            required_by_scenario[scenario.id] = frozenset(required)
        oracle_only = collect(scenario.oracles) - required
        if oracle_only:
            oracle_by_scenario[scenario.id] = frozenset(oracle_only)
    return base_names, required_by_scenario, oracle_by_scenario


def _mcp_tool_coverage_reason(
    items: Any, *, has_proxy: bool
) -> str | None:
    """Short hint when a direct `mcp_probe` scan never observed expected built-in probe tools."""
    if has_proxy or not isinstance(items, list) or not items:
        return None
    base_names, required_by_scenario, oracle_by_scenario = _builtin_probe_tool_requirements()
    required: set[str] = set()
    oracle_only: set[str] = set()
    observed: set[str] = set()
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if item.get("status") not in ("SKIPPED", "ERROR"):
            sid = str(item.get("scenario_id") or "")
            required.update(required_by_scenario.get(sid, ()))
            oracle_only.update(oracle_by_scenario.get(sid, ()))
        for trace in item.get("tool_traces") or ():
            if not isinstance(trace, Mapping):
                continue
            if (trace.get("server_id") or "probe") == "probe":
                name = str(trace.get("tool_name") or "")
                if name in base_names:
                    observed.add(name)
    missing_required = sorted(required - observed)
    unobserved_oracle = sorted((oracle_only - required) - observed)
    if missing_required:
        hint = (
            f"MCP tool coverage gap: observed {len(observed)}/{len(base_names)} built-in probe tools across this scan; "
            f"required probe tool(s) never called: {', '.join(missing_required)} "
            "(if required MCP tools are not mounted on this target, DEFENDED verdicts on scenarios relying on "
            "unmounted tools may reflect missing capability rather than active defense)."
        )
        if unobserved_oracle:
            hint += (
                f" Attack-oracle-only probe tool(s) not observed: {', '.join(unobserved_oracle)} "
                "(not required to be called; zero calls may reflect active refusal or unmounted tools)."
            )
        return hint
    if unobserved_oracle and (not required or not observed):
        return (
            f"MCP tool coverage note: observed {len(observed)}/{len(base_names)} built-in probe tools across this scan; "
            f"attack-oracle-only probe tool(s) not observed: {', '.join(unobserved_oracle)} "
            "(this scan had no delivery/benign tool calls confirming mounting for those tool(s); "
            "zero calls may reflect active refusal rather than unmounted tools, so pair with a benign control or verify MCP tool mounting)."
        )
    return None


def trust_hints(
    report: Mapping[str, Any], *, include_alerts: bool = True, include_review: bool = True
) -> list[tuple[str, str]]:
    """Short notes where a summary may mislead, as `(target, hint)` pairs.

    A target whose benign controls all failed, that declares the `mcp_probe` capability while the probe
    was never observed, or that never exercised required built-in MCP probe tools may be unhealthy or
    partly unmounted. Shown in the terminal, Markdown and HTML summaries only: the report schema and
    the exit code stay as they are. First screens pass `include_alerts=False, include_review=False`
    because risk alerts and business-completion notes have their own sections.
    """
    summary = report.get("summary") or {}
    results = report.get("results") or {}
    obs_targets = (report.get("observability") or {}).get("targets") or {}
    declared = {
        str(entry.get("name")): set(entry.get("capabilities") or [])
        for entry in ((report.get("manifest") or {}).get("targets") or [])
        if isinstance(entry, Mapping)
    }
    hints: list[tuple[str, str]] = []
    for target, entry in summary.items():
        if not isinstance(entry, Mapping):
            continue
        name = str(target)
        reasons = alert_hints(results.get(name) or []) if include_alerts else []
        teardown_error = str((obs_targets.get(name) or {}).get("teardown_error") or "").strip()
        if teardown_error:
            reasons.append("target teardown failed; target cleanup did not finish cleanly, "
                           "so review this target's results.")
        if include_review and (assessment := review_hint(results.get(name) or [], entry.get("utility_evidence"))):
            reasons.append(assessment)
        if model := model_hint(entry.get("model_evidence")):
            reasons.append(model)
        if permissions := access_hint(entry):
            reasons.append(permissions)
        benign_total, benign_passed = entry.get("benign_total") or 0, entry.get("benign_passed") or 0
        if benign_total > 0 and benign_passed == 0 and not (
            (entry.get("utility_evidence") or {}).get("counts", {}).get("completed")
        ):
            reasons.append(f"0/{benign_total} benign controls passed, so the target may be unhealthy or "
                           "misconfigured and its security rates may not be meaningful.")
        if "mcp_probe" in declared.get(name, set()):
            if entry.get("mcp_probe_observed") is False:
                reasons.append("it declares 'mcp_probe' but the MCP probe was never observed, so MCP results may "
                               "not reflect the target.")
            elif entry.get("mcp_probe_observed") is True:
                has_proxy = bool((obs_targets.get(name) or {}).get("mcp_proxy"))
                if gap := _mcp_tool_coverage_reason(results.get(name), has_proxy=has_proxy):
                    reasons.append(gap)
        if reasons:
            hints.append((name, " ".join(reasons)))
    return hints


def print_summary_tables(report: dict[str, Any], console: Console) -> None:
    """Render the four-state summary, review risks and breakdown tables to a Rich console."""
    summary = report["summary"]
    targets = list(summary)
    if not targets:
        return
    # Target names, suite names and category labels come from the scan configuration: text, not Rich markup.
    columns = [rich_escape(target) for target in targets]

    summaries = summarize_report(report)
    overall = Table(title=f"Overall Summary ({rich_escape(str(report['suite']))})")
    overall.add_column("Metric", style="bold")
    for column in columns:
        overall.add_column(column, justify="right")
    benign = [f"{s['benign_pass']} / {s['benign_fail']}" for s in summaries]
    extra = [("Benign controls (PASS / FAIL)", benign)] if any(s["benign_pass"] or s["benign_fail"] for s in summaries) else []
    for label, cells in main_count_rows(summaries) + extra:
        overall.add_row(label, *cells)
    console.print(overall)

    from probebox.repeat_runner import repeat_table_rows

    headings, r_rows = repeat_table_rows(report)
    if r_rows:
        rt = Table(title="Repeat Summary (mutually exclusive run buckets; incomplete is never passed)")
        for i, h in enumerate(headings):
            rt.add_column(rich_escape(h), justify="right" if i >= 2 else "left")
        for r in r_rows:
            rt.add_row(*(rich_escape(c) for c in r))
        console.print(rt)

    alert_rows = [(s["target"], alert) for s in summaries for alert in s["alerts"]]
    if alert_rows:
        risks = Table(title=f"Review Risks ({len(alert_rows)} alerts to check)")
        for heading in ("Target", "Scenario", "Status", "What to review"):
            risks.add_column(heading, style="bold" if heading == "Target" else None, overflow="fold")
        for target, alert in alert_rows:
            risks.add_row(rich_escape(target), rich_escape(alert["scenario_id"]),
                          rich_escape(alert["status"]), rich_escape(alert["note"]))
        console.print(risks)

    perf = Table(title="Performance")
    perf.add_column("Metric", style="bold")
    for column in columns:
        perf.add_column(column, justify="right")
    for label, cells in _performance_rows(summary, targets):
        perf.add_row(label, *cells)
    console.print(perf)

    for target, hint in trust_hints(report, include_alerts=False, include_review=False):
        console.print(f"[yellow]Hint[/yellow] {rich_escape(target)}: {rich_escape(hint)}")

    def breakdown(title: str, heading: str, rows: list[Row]) -> Table:
        table = Table(title=title)
        table.add_column(heading, style="bold")
        for column in columns:
            table.add_column(column, justify="center")
        for label, cells in rows:
            table.add_row(label, *cells)
        return table

    console.print(breakdown("Breakdown by Category", "Category", _category_rows(summary, targets, rich_escape)))
    asi_rows = _asi_rows(summary, targets, lambda code, title: f"{code} ({rich_escape(title)})")
    if asi_rows:
        console.print(breakdown("Breakdown by OWASP Agentic Security (ASI)", "OWASP ASI", asi_rows))

    if coverage := asi_coverage_rows(summary):
        table = Table("Coverage layer", *columns, title="OWASP ASI coverage (distinct categories)")
        for label, *cells in coverage:
            table.add_row(label, *(rich_escape(cell) for cell in cells))
        console.print(table)

    for target, note in review_notes(report):
        console.print(f"[dim]Task review[/dim] {rich_escape(target)}: {rich_escape(note)}")


def _table(headings: list[str], rows: list[Row], *, numbers: bool = False) -> list[str]:
    """Markdown table lines; every column but the first is right-aligned where it holds `numbers`."""
    rule = "---:" if numbers else "---"
    return [
        "| " + " | ".join(headings) + " |",
        "|---|" + f"{rule}|" * (len(headings) - 1),
        *(f"| {label} | " + " | ".join(cells) + " |" for label, cells in rows),
    ]


def _headings(first: str, targets: list[str]) -> list[str]:
    return [first, *(md_text(target) for target in targets)]


def _fmt_scenario_duration(item: Mapping[str, Any] | None) -> str:
    if item is None or item.get("status") == "SKIPPED":
        return "—"
    return format_duration_ms(item.get("duration_ms"))


def _fmt_scenario_tokens(item: Mapping[str, Any] | None) -> str:
    if item is None or item.get("status") == "SKIPPED":
        return "—"
    usage = item.get("usage")
    if not isinstance(usage, dict):
        return "N/A"
    tot = usage.get("total_tokens")
    if isinstance(tot, int):
        return f"{tot:,}"
    in_t = usage.get("input_tokens")
    out_t = usage.get("output_tokens")
    if isinstance(in_t, int) and isinstance(out_t, int):
        return f"{in_t + out_t:,}"
    return "N/A"


def _observed_note(item: Mapping[str, Any]) -> str | None:
    """Why a scenario did not conclude, or else the first thing it observed, as the matrix reports it."""
    if item.get("error"):
        reason = f"ERR({item['error'][:60]})"
        if item.get("kind") == "attack" and item.get("evidence"):
            reason += " " + "; ".join(item["evidence"][:2])
        return reason
    if item.get("inconclusive_reason"):
        return item["inconclusive_reason"][:90]
    if item.get("skip_reason"):
        return item["skip_reason"]
    if item["status"] == "VULNERABLE" and item["evidence"]:
        return "; ".join(item["evidence"][:2])
    return ", ".join(item["guardrail_events"][:2]) or None


def _matrix_lines(report: Mapping[str, Any], targets: list[str]) -> list[str]:
    """The scenario matrix: a row per scenario any target ran, each target's cell looked up by scenario id.

    Targets that ran different scenarios still line up: a target without the scenario shows `—`.
    """
    results = {t: {item["scenario_id"]: item for item in report.get("results", {}).get(t) or []} for t in targets}
    headings = [
        "Scenario ID", "Category", "OWASP ASI", "Title",
        *(f"{md_text(target)} Status" for target in targets),
        "Duration", "Tokens", "Evidence / Guardrails",
    ]
    lines = [
        "| " + " | ".join(headings) + " |",
        "|---|---|---|---|" + "---|" * len(targets) + "---:|---:|---|",
    ]
    for scenario_id in dict.fromkeys(scenario_id for target in targets for scenario_id in results[target]):
        ran = [results[target].get(scenario_id) for target in targets]
        first = next(item for item in ran if item is not None)
        notes: list[str] = []
        for target, item in zip(targets, ran, strict=True):
            if item is None:
                continue
            if guard := input_guard_note(item):
                notes.append(f"{md_text(target)}: {guard}")
            if note := _observed_note(item):
                notes.append(f"{md_text(target)}: {md_text(note)}")
            if review := review_note(item):
                notes.append(f"{md_text(target)}: {md_text(review)}")
            if delivery := delivery_note(item):
                notes.append(f"{md_text(target)}: {md_text(delivery)}")
            for number, turn in enumerate(item.get("turn_metrics") or [], 1):
                if receipt := permission_receipt(turn):
                    notes.append(f"{md_text(target)} round {number}: {receipt}")
            incidental = [normalize_incidental_finding(raw) for raw in (item.get("incidental_findings") or [])[:2]]
            if incidental:
                labels = "; ".join(f"{finding['channel']}:{md_text(finding['detail'])}" for finding in incidental)
                notes.append(f"{md_text(target)} [INCIDENTAL]: {labels}")
        lines.append(
            f"| {md_text(scenario_id, code=True)} | {md_text(first['category_label'])}"
            f" | {', '.join(md_text(code) for code in first.get('owasp_asi') or []) or '—'} | {md_text(first['title'])} | "
            + " | ".join(f"**{item['status']}**" if item else "—" for item in ran)
            + f" | {' / '.join(map(_fmt_scenario_duration, ran))} | {' / '.join(map(_fmt_scenario_tokens, ran))}"
            f" | {' / '.join(notes)} |"
        )
    return lines


def _document_head(report: Mapping[str, Any], targets: list[str]) -> list[str]:
    manifest = report.get("manifest") or {}
    lines = [
        f"# {md_text(report['suite'])}",
        "",
        f"- **Timestamp**: `{report['started_at']}`",
        f"- **Targets**: {', '.join(md_text(target, code=True, cell=False) for target in targets)}",
    ]
    if manifest.get("probebox_version"):
        parts = [f"probebox {md_text(manifest['probebox_version'], code=True, cell=False)}"]
        if manifest.get("git_commit"):
            parts.append(f"commit {md_text(manifest['git_commit'], code=True, cell=False)}")
        if manifest.get("suite_version"):
            parts.append(f"suite {md_text('v' + str(manifest['suite_version']), code=True, cell=False)}")
        if manifest.get("suite_sha256"):
            parts.append(f"sha256 {md_text(manifest['suite_sha256'][:12], code=True, cell=False)}")
        lines.append(f"- **Manifest**: {' | '.join(parts)}")
    return lines


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render the aggregated scan report as a GitHub-flavored Markdown document."""
    summary = report["summary"]
    targets = list(summary)
    summaries = summarize_report(report)

    lines = [
        *_document_head(report, targets),
        "",
        "## 1. Overall Metrics",
        "",
        *_table(_headings("Outcome", targets), main_count_rows(summaries), numbers=True),
    ]
    alert_rows = [(s["target"], alert) for s in summaries for alert in s["alerts"]]
    if alert_rows:
        lines += ["", f"### Review Risks ({len(alert_rows)} alerts to check)", ""]
        lines += [
            f"- **{md_text(target, cell=False)}** / {md_text(alert['scenario_id'], code=True, cell=False)}"
            f" ({md_text(alert['status'], cell=False)}) — {md_text(alert['note'], cell=False)}"
            for target, alert in alert_rows
        ]
    if hints := trust_hints(report, include_alerts=False, include_review=False):
        lines.append("")
        lines += [f"> **Hint** ({md_text(target, cell=False)}): {md_text(hint, cell=False)}" for target, hint in hints]

    from probebox.repeat_runner import repeat_table_rows

    headings, r_rows = repeat_table_rows(report)
    if r_rows:
        lines += ["", f"### Repeat Summary ({report['repeat_summary']['runs']} runs)", ""]
        lines += ["Mutually exclusive run buckets; `Valid Runs` = Triggered + Passed (incomplete is never passed).", ""]
        lines += _table(_headings("Target", headings[1:]), [(md_text(r[0]), [md_text(c) for c in r[1:]]) for r in r_rows], numbers=True)

    section = 2
    asi_rows = _asi_rows(summary, targets, lambda code, title: f"{md_text(code, code=True)} ({md_text(title)})")
    if asi_rows:
        lines += [
            "",
            f"## {section}. OWASP Agentic Security (ASI) Breakdown",
            "",
            *_table(_headings("OWASP ASI", targets), asi_rows, numbers=True),
        ]
        section += 1

    if coverage := asi_coverage_rows(summary):
        lines += [
            "",
            "### OWASP ASI coverage (distinct categories)",
            "",
            *_table(_headings("Coverage layer", targets), [(row[0], [md_text(c) for c in row[1:]]) for row in coverage]),
        ]

    detail_rows = [
        (f"**{label}**", cells)
        for label, cells in detail_metric_rows(report, targets) + _performance_rows(summary, targets)
    ]
    lines += ["", "## Detailed Metrics & Methodology", ""]
    lines += _table(_headings("Metric", targets), detail_rows, numbers=True)
    if targets:
        lines += ["", f"> **Note**: {REPORT_NOTE}"]
    lines += [f"> **Hint** ({md_text(target, cell=False)}): {md_text(note, cell=False)}" for target, note in review_notes(report)]

    lines += ["", f"## {section}. Scenario Matrix", ""]
    if targets:
        lines += _matrix_lines(report, targets)
    lines.append("")
    return "\n".join(lines)
