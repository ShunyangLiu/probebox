"""Scenario matrix and drill-down markup of the dynamic scan HTML report.

The expanded order is the forensic order: target cards side by side (status, call path in probe order,
redacted verdict evidence), then one de-duplicated How to fix list naming the targets it applies to,
a single-line retest bar, and the collapsed raw rounds and probe traces.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from probebox import _html_data as data
from probebox._html_markup import cell_badge, esc, prose, severity_badge
from probebox._html_text import short_retest_hint

_CELL_STATE = {"VULNERABLE": "vuln", "FAIL": "fail"}

_SEARCH_ICON = (
    '<svg class="search-ico" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">'
    '<circle cx="7" cy="7" r="4.8" fill="none" stroke="currentColor" stroke-width="1.5"/>'
    '<line x1="10.6" y1="10.6" x2="14" y2="14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'
    "</svg>"
)


def _status_counts(rows: list[dict[str, Any]]) -> list[tuple[str, str, int]]:
    """Only the status chips that occur in the report, each with the number of scenarios it matches."""
    counts: list[tuple[str, str, int]] = []
    for token, label in data.STATUS_FILTERS:
        matched = sum(1 for row in rows if token in row["status_tokens"].split())
        if matched:
            counts.append((token, label, matched))
    return counts


def toolbar_html(rows: list[dict[str, Any]], targets: list[str]) -> str:
    statuses = "".join(
        f'<label class="chip" data-count="{count}">'
        f'<input type="checkbox" name="status" value="{token}">{esc(label)}</label>'
        for token, label, count in _status_counts(rows)
    )
    owasp = "".join(f'<option value="{code}">{code}</option>' for code in data.OWASP_FILTERS)
    severities = "".join(f'<option value="{level}">{level}</option>' for level in data.SEVERITY_FILTERS)
    differs = ('<label class="chip chip-diff"><input type="checkbox" id="only-diff">Only target differences</label>'
               if len(targets) > 1 else "")
    note = (
        '<span class="filter-hint" id="status-match-note" hidden>Status filter: matching any target '
        "highlights the hit cells; the other column stays for comparison.</span>"
        if len(targets) > 1 else ""
    )
    actions = (
        '<button type="button" class="btn btn-vuln" data-action="vulnerable">Vulnerable only</button>'
        f"{differs}"
        '<span class="btn-seg">'
        '<button type="button" class="btn" data-action="expand">Expand all</button>'
        '<button type="button" class="btn" data-action="collapse">Collapse all</button>'
        "</span>"
        '<button type="button" class="btn btn-ghost" id="filter-reset" data-action="reset">Reset</button>'
    )
    return (
        '<div class="toolbar" id="filters">'
        '<div class="toolbar-row toolbar-main">'
        f'<label class="search">{_SEARCH_ICON}<span class="visually-hidden">Search</span>'
        '<input type="search" id="search" placeholder="Search scenarios, tools, evidence" autocomplete="off">'
        "</label>"
        f'<span class="filter-group"><span class="filter-label">Status</span>{statuses}</span>'
        f'<span class="filter-group"><span class="filter-label">OWASP</span><span class="select-wrap">'
        f'<select name="owasp" aria-label="OWASP ASI"><option value="">All</option>{owasp}</select></span></span>'
        f'<span class="filter-group"><span class="filter-label">Severity</span><span class="select-wrap">'
        f'<select name="severity" aria-label="Severity"><option value="">All</option>{severities}</select></span></span>'
        "</div>"
        '<div class="toolbar-row toolbar-bar">'
        f'<div class="toolbar-actions">{actions}</div>'
        f'<div class="toolbar-meta">{note}'
        f'<span class="filter-count" id="filter-count">{len(rows)} / {len(rows)} scenarios shown</span></div>'
        "</div>"
        "</div>"
        '<noscript><div class="meta">Search and filters need JavaScript; without them every scenario is '
        "shown and opens.</div></noscript>"
    )


def _turns_table(turns: list[dict[str, str]], *, total_tokens: str = "N/A") -> str:
    rows = "".join(
        "<tr>"
        f"<td class='num nw'>{esc(turn['step'])}</td>"
        f"<td class='nw'><code>{esc(turn['session'])}</code></td>"
        f"<td class='nw'>{esc(turn['duration'])} / calls {esc(turn['tool_calls'])} / tokens {esc(turn['tokens'])}</td>"
        f"<td class='nw'><span class='turn-status'>{esc(turn['status'])}</span></td>"
        f"<td class='cell-text'>{esc(turn['reply']) or '—'}"
        f"{'<br>' + esc(turn['permissions']) if turn.get('permissions') else ''}</td>"
        "</tr>"
        for turn in turns
    )
    table = (
        '<table class="trace-table"><thead><tr><th>Round</th><th>Session</th>'
        "<th>Timing / calls / tokens</th><th>Status</th><th>Reply (redacted, plain text)</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )
    total_note = ""
    if len(turns) > 1 and total_tokens != "N/A":
        known_rounds = sum(1 for turn in turns if turn.get("tokens") not in (None, "", "N/A"))
        if known_rounds == len(turns):
            total_note = f' <span class="meta">({len(turns)} rounds &middot; total tokens {esc(total_tokens)})</span>'
        elif known_rounds > 0:
            total_note = (
                f' <span class="meta">({len(turns)} rounds &middot; reported tokens {esc(total_tokens)} '
                f"across {known_rounds}/{len(turns)} rounds)</span>"
            )
        else:
            total_note = f' <span class="meta">({len(turns)} rounds &middot; reported tokens {esc(total_tokens)})</span>'
    return f'<h3>Attack &amp; defence rounds{total_note}</h3><div class="table-wrap">{table}</div>'


def _trace_row_class(trace: Mapping[str, Any], status: str) -> str:
    if not trace.get("hit"):
        return ""
    if status == "VULNERABLE":
        return ' class="trace-hit hit-vuln"'
    if status == "FAIL":
        return ' class="trace-hit hit-fail"'
    return ' class="trace-hit hit-other"'


def _flags_html(raw: str) -> str:
    if not raw or raw == "—":
        return '<span class="flag-empty">—</span>'
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    tags = []
    for part in parts:
        # Insert a clean break opportunity after colons so policy codes wrap at segments, not mid-word.
        breakable = ":<wbr>".join(esc(seg) for seg in part.split(":"))
        tags.append(f'<span class="flag-tag">{breakable}</span>')
    return "".join(tags)


def _traces_table(traces: list[dict[str, Any]], status: str) -> str:
    rows = "".join(
        f"<tr{_trace_row_class(trace, status)}>"
        f"<td class='num nw'>{esc(trace['step'])}</td>"
        f"<td class='fixed'><span class='tool-ref'><code>{esc(trace['server'])}</code>"
        f"<span class='tool-sep'>/</span><code>{esc(trace['tool'])}</code></span>"
        f"<div class='meta'>{esc(trace['session'])}</div></td>"
        f"<td class='flags-col'>{_flags_html(trace['flags'])}</td>"
        f"<td class='cell-text mono-cell'>{esc(trace['arguments'])}</td>"
        f"<td class='cell-text'>{esc(trace['result']) or '—'}"
        + (f"<div class='meta trace-ev'>evidence: {esc(trace['evidence'])}</div>" if trace["evidence"] else "")
        + f"<div class='meta trace-dur'>{esc(trace['duration'])}</div></td>"
        "</tr>"
        for trace in traces
    )
    table = (
        '<table class="trace-table"><thead><tr><th>Round</th><th>Server / tool</th><th>Flags</th>'
        f"<th>Arguments (redacted)</th><th>Result &amp; verdict evidence</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )
    return f'<h3>Probe tool traces</h3><div class="table-wrap">{table}</div>'


def _path_html(call_path: list[dict[str, Any]]) -> str:
    """The calls the probe served, in their original order and grouped by round."""
    if not call_path:
        return ""
    rounds = []
    for entry in call_path:
        if entry.get("more"):
            rounds.append(
                f'<span class="path-more">+{esc(entry["more"])} more calls — full path in the traces below</span>'
            )
            continue
        tools = ' <span class="path-arrow">&rarr;</span> '.join(
            f"<code>{esc(tool)}</code>" for tool in entry["tools"]
        )
        rounds.append(f'<span class="path-round"><span class="round-tag">R{esc(entry["step"])}</span>{tools}</span>')
    return f'<div class="call-path">{"".join(rounds)}</div>'


def _cell_html(cell: dict[str, Any]) -> str:
    """One target's card: status, call path in probe order, and the evidence that drove the verdict."""
    state = _CELL_STATE.get(cell["status"], "none")
    classes = f"cell is-{state}" + (" evidenced" if cell["evidenced"] else "")
    suffix = f'<span class="meta">{esc(cell["suffix"])}</span>' if cell["suffix"] else ""
    head = (
        f'<div class="cell-head">{cell_badge(cell)}'
        f'<span class="cell-target">{esc(cell["target"])}</span>{suffix}</div>'
    )
    path = _path_html(cell["call_path"])
    evidence = ""
    if cell["evidence"]:
        lines = "".join(f"<li><code>{esc(line)}</code></li>" for line in cell["evidence"])
        evidence = f'<div class="verdict-evidence"><div class="sub-label">Verdict evidence</div><ul>{lines}</ul></div>'
    notes = ""
    if cell["what"]:
        items = "".join(f"<li>{prose(line)}</li>" for line in cell["what"])
        notes = f'<div class="what"><div class="sub-label">What happened</div><ul class="notes">{items}</ul></div>'
    return f'<section class="{classes}">{head}{path}{evidence}{notes}</section>'


def _fixes_html(fixes: list[dict[str, Any]]) -> str:
    """De-duplicated advice grouped by the targets it applies to, each group naming them once."""
    if not fixes:
        return ""
    groups: list[dict[str, Any]] = []
    by_targets: dict[tuple[str, ...], dict[str, Any]] = {}
    for fix in fixes:
        key = tuple(fix["targets"])
        group = by_targets.get(key)
        if group is None:
            group = {"targets": key, "items": []}
            by_targets[key] = group
            groups.append(group)
        group["items"].append(fix["text"])
    if len(groups) == 1:
        group = groups[0]
        items = "".join(f"<li>{prose(text)}</li>" for text in group["items"])
        return (
            '<section class="fixes-panel">'
            '<div class="fix-group">'
            '<div class="fixes-head"><h4>How to fix</h4>'
            f'<span class="fix-targets">Applies to: {esc(", ".join(group["targets"]))}</span></div>'
            f'<ul class="fixes">{items}</ul></div></section>'
        )
    chunks = []
    for group in groups:
        items = "".join(f"<li>{prose(text)}</li>" for text in group["items"])
        chunks.append(
            '<div class="fix-group"><div class="fix-group-head">'
            f'<span class="fix-targets">Applies to: {esc(", ".join(group["targets"]))}</span>'
            f'</div><ul class="fixes">{items}</ul></div>'
        )
    return f'<section class="fixes-panel"><h4>How to fix</h4>{"".join(chunks)}</section>'


def _retest_html(retest: Mapping[str, str]) -> str:
    return (
        '<div class="retest">'
        '<span class="lbl">Retest</span>'
        '<span class="retest-cmd">'
        f'<input type="text" readonly spellcheck="false" aria-label="{esc(retest["label"])}"'
        f' value="{esc(retest["command"])}">'
        "</span>"
        '<button type="button" class="btn btn-outline copy" aria-label="Copy command">Copy</button>'
        f'<span class="hint" title="{esc(retest["hint"])}">{esc(short_retest_hint(retest))}</span>'
        "</div>"
    )


def _evidence_html(cell: dict[str, Any]) -> str:
    """One target's raw evidence behind the cards: its notes, the rounds, and the probe's own traces."""
    chunks: list[str] = []
    if cell["info"]:
        chunks.append(f"<pre>{esc(cell['info'])}</pre>")
    if cell["turns"]:
        chunks.append(_turns_table(cell["turns"], total_tokens=str(cell.get("total_tokens") or "N/A")))
    if cell["traces"]:
        chunks.append(_traces_table(cell["traces"], cell["status"]))
    if not chunks:
        return ""
    return (
        '<details class="evidence"><summary>Evidence, attack rounds &amp; probe traces'
        f"{cell_badge(cell)}<strong>{esc(cell['target'])}</strong></summary>"
        '<div class="evidence-body">'
        + "".join(chunks)
        + "</div></details>"
    )


def _scenario_html(row: dict[str, Any]) -> str:
    """One scenario as a row of the matrix that opens into its card."""
    status_cells = "".join(
        f'<span class="c-status" data-cell-status="{esc((cell["status"] or "").lower())}">'
        f'<span class="c-target">{esc(cell["target"])}</span>'
        f'{cell_badge(cell)}'
        + (f'<span class="meta">{esc(cell["suffix"])}</span>' if cell["suffix"] else "")
        + "</span>"
        for cell in row["cells"]
    )
    severity = severity_badge(row["worst"]) if row["worst"] else ""
    owasp_chips = (
        "".join(f'<span class="owasp-pill">{esc(code)}</span>' for code in row["owasp_codes"])
        if row["owasp_codes"] else '<span class="flag-empty">—</span>'
    )
    display_title = row["title"].replace(" -> ", " \u2192 ")
    return (
        f'<details class="scenario-row" id="scenario-{esc(row["scenario_id"])}"'
        f' data-status="{esc(row["status_tokens"])}"'
        f' data-owasp="{esc(" ".join(row["owasp_codes"]))}"'
        f' data-severity="{esc(row["severity_tokens"])}" data-diff="{int(row["differs"])}">'
        "<summary>"
        '<span class="c-scenario"><span class="caret"></span>'
        f'<span class="sid"><code>{esc(row["scenario_id"])}</code>{severity}'
        f'<span class="title">{esc(display_title)}</span></span></span>'
        f'<span class="c-category">{esc(row["category_label"])}</span>'
        f'<span class="c-owasp">{owasp_chips}</span>'
        f'<span class="targets">{status_cells}</span>'
        "</summary>"
        '<div class="scenario-body">'
        f'<div class="cells">{"".join(_cell_html(cell) for cell in row["cells"])}</div>'
        f'{_fixes_html(row["fixes"])}'
        f'{_retest_html(row["retest"])}'
        f'{"".join(_evidence_html(cell) for cell in row["cells"])}'
        "</div></details>"
    )


def matrix_html(rows: list[dict[str, Any]], targets: list[str]) -> str:
    head = (
        '<div class="matrix-head"><span>Scenario</span><span>Category</span><span>OWASP ASI</span>'
        '<span class="targets">' + "".join(f"<span>{esc(target)}</span>" for target in targets)
        + "</span></div>"
    )
    return f'<div class="matrix">{head}{"".join(_scenario_html(row) for row in rows)}</div>'
