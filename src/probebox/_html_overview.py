"""Overview sections of the dynamic scan HTML report: target cards, hints, budget, ASI and findings."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from probebox._html_markup import esc, prose, severity_badge, table_wrap
from probebox.standards import owasp_asi_title

_PCT_RE = re.compile(r"\((\d+)%\)")


def _risk_inline(risk: Mapping[str, Any] | None) -> str:
    """The outcome distribution bar and its legend; the legend lists only outcomes that occurred."""
    if not risk:
        return ""
    total = sum(int(count) for _, _, count in risk["segments"])
    segments = "".join(
        f'<span class="{key}" style="flex-grow:{count}"></span>'
        for key, _, count in risk["segments"] if count
    )
    legend = "".join(
        f'<span class="lg {key}">{esc(label)} {esc(count)}</span>'
        for key, label, count in risk["segments"] if count
    )
    unit = "scenario" if total == 1 else "scenarios"
    return (
        '<div class="risk-wrap">'
        f'<div class="risk-head"><span class="risk-title">Outcome distribution</span>'
        f'<span class="risk-total">{total} {unit}</span></div>'
        f'<div class="risk-bar" role="img" aria-label="{esc(risk["aria"])}">{segments}</div>'
        f'<div class="risk-legend">{legend}</div>'
        "</div>"
    )


def _metric_html(metric: Mapping[str, str]) -> str:
    if metric["rate"]:
        value = (
            f'<span class="metric-rate">{esc(metric["rate"])}</span>'
            f'<span class="metric-ratio">{esc(metric["ratio"])}</span>'
        )
    else:
        value = esc(metric["ratio"])
    return (
        f'<div class="metric tone-{esc(metric["tone"])}">'
        f'<div class="metric-name">{esc(metric["name"])}</div>'
        f'<div class="metric-value">{value}</div>'
        f'<div class="metric-cap">{esc(metric["caption"])}</div>'
        "</div>"
    )


def _stats_html(stats: list[dict[str, str]]) -> str:
    items = "".join(
        f'<div class="stat"><dt>{esc(stat["label"])}</dt><dd>{esc(stat["value"])}</dd>'
        + (f'<span class="stat-note">{esc(stat["note"])}</span>' if stat["note"] else "")
        + "</div>"
        for stat in stats
    )
    return f'<dl class="stats">{items}</dl>'


def cards_html(cards: list[dict[str, Any]], risks: Mapping[str, dict[str, Any]]) -> str:
    """One card per target: header pill, four-state metrics, outcome bar and folded detailed rates."""
    parts: list[str] = []
    for card in cards:
        pill = (
            f'<span class="target-pill tone-{esc(card["pill_tone"])}">{esc(card["summary_pill"])}</span>'
            if card.get("summary_pill") else ""
        )
        detail_stats = _stats_html(card["detail_stats"]) if card["detail_stats"] else ""
        states = "".join(_metric_html(metric) for metric in card["states"])
        rates = _metric_html(card["asr"]) + _metric_html(card["benign"])
        parts.append(
            '<div class="card target-card">'
            f'<div class="card-top"><div class="card-label">{esc(card["label"])}</div>{pill}</div>'
            + f'<div class="metrics">{states}</div>'
            + _risk_inline(risks.get(card["target"]))
            + _stats_html(card["stats"])
            + '<details><summary>Detailed metrics &amp; methodology</summary>'
            + f'<div class="metrics">{rates}</div>{detail_stats}</details>'
            + "</div>"
        )
    return f'<div class="cards">{"".join(parts)}</div>'


def review_alerts_html(groups: list[dict[str, Any]]) -> str:
    """The prominent review-risk warning box; empty when nothing needs review."""
    if not groups:
        return ""
    count = sum(len(group["alerts"]) for group in groups)
    rows = "".join(
        f"<div><strong>{esc(group['target'])}</strong> · <code>{esc(alert['scenario_id'])}</code> "
        f"({esc(alert['status'])}) — {esc(alert['note'])}</div>"
        for group in groups for alert in group["alerts"]
    )
    return f'<div class="warn-box"><strong>Review risks ({count})</strong>{rows}</div>'


def hints_html(hints: list[dict[str, str]]) -> str:
    rows = "".join(
        f"<div><strong>{esc(hint['target'])}</strong>: {esc(hint['hint'])}</div>" for hint in hints
    )
    return f'<div class="warn-box">{rows}</div>'


def budget_html(budget: Mapping[str, Any]) -> str:
    parts: list[str] = ["<h2>Budget &amp; Spend Ledger</h2>"]
    if budget["exceeded"] or budget["warnings"]:
        warnings = "".join(f"<div>{esc(entry)}</div>" for entry in budget["warnings"])
        parts.append(
            '<div class="warn-box">'
            f"<strong>Status:</strong> {esc(budget['status'])} "
            f"| Enforcement: <code>{esc(budget['enforcement'])}</code> "
            f"| Overshoot: <code>{esc(budget['overshoot'])}</code>"
            f"{warnings}"
            "</div>"
        )
    rows: list[str] = []
    for label, entry in (("Active Run", budget["active"]), ("Historical Reused", budget["historical"])):
        rows.append(
            f"<tr><td>{label}</td><td class='num'>{esc(entry['requests'])}</td>"
            f"<td class='num'>{esc(entry['tokens'])}</td>"
            f"<td class='num'>{esc(entry['provider_credits'])}</td>"
            f"<td class='num'>{esc(entry['unknown_usage_calls'])}</td></tr>"
        )
    table = (
        "<table><thead><tr>"
        "<th>Bucket</th><th class='num'>Calls</th><th class='num'>Tokens</th>"
        "<th class='num'>Provider Credits</th>"
        "<th class='num'>Unknown Usage Calls</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )
    parts.append(table_wrap(table))
    return "\n".join(parts)


def _asi_cell_html(cell: Mapping[str, str]) -> str:
    tone = cell["tone"]
    text = cell["text"]
    match = _PCT_RE.search(text) if tone in ("bad", "good") else None
    if match:
        pct = min(max(int(match.group(1)), 0), 100)
        meter = f'<span class="asi-meter" aria-hidden="true"><span class="asi-fill" style="width:{pct}%"></span></span>'
        return f"<td class='num asi-cell tone-{esc(tone)}'><span class='asi-val'>{meter}<span class='asi-txt'>{esc(text)}</span></span></td>"
    return f"<td class='num asi-cell tone-{esc(tone)}'><span class='asi-txt'>{esc(text)}</span></td>"


def asi_html(asi: Mapping[str, Any]) -> str:
    header = "".join(f"<th class='num asi-target'>{esc(target)}</th>" for target in asi["targets"])
    rows = "".join(
        "<tr><td><span class='asi-cat'>"
        f"<code class='asi-code'>{esc(row['code'])}</code>"
        f"<span class='asi-title'>{esc(owasp_asi_title(row['code']))}</span>"
        "</span></td>"
        + "".join(_asi_cell_html(cell) for cell in row["cells"])
        + "</tr>"
        for row in asi["rows"]
    )
    table = (
        f'<table class="asi-table"><thead><tr><th>OWASP ASI</th>{header}</tr></thead>'
        f"<tbody>{rows}</tbody></table>"
    )
    return (
        '<div class="sec-head">'
        "<h2>OWASP Agentic Security (ASI) Breakdown</h2>"
        f'<p class="sec-note">{esc(asi["note"])}</p>'
        f"</div>\n{table_wrap(table)}"
    )


def coverage_html(coverage: Mapping[str, Any]) -> str:
    header = "".join(f"<th>{esc(target)}</th>" for target in coverage["targets"])
    rows = "".join("<tr>" + "".join(f"<td>{esc(cell)}</td>" for cell in row) + "</tr>"
                   for row in coverage["rows"])
    table = f"<table><thead><tr><th>Coverage layer</th>{header}</tr></thead><tbody>{rows}</tbody></table>"
    return f"<h2>OWASP ASI coverage (distinct categories)</h2>\n{table_wrap(table)}"


def findings_html(findings: list[dict[str, str]]) -> str:
    rows = "".join(
        "<tr>"
        f"<td>{severity_badge(finding['severity'])}</td>"
        f"<td class='nw'><code>{esc(finding['rule_id'])}</code></td>"
        f"<td class='nw'>{esc(finding['source'])}</td>"
        f"<td class='nw'>{esc(finding['channel'])}</td>"
        f"<td>{esc(finding['location'])}</td>"
        f"<td>{esc(finding['summary'])}</td>"
        "</tr>"
        for finding in findings
    )
    table = (
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Source</th><th>Channel</th>"
        f"<th>Location</th><th>Summary</th></tr></thead><tbody>{rows}</tbody></table>"
    )
    return f"<h2>Unified Findings ({len(findings)})</h2>\n{table_wrap(table)}"


# Kept here because the overview's prose helper is shared with the scenario cards.
__all__ = [
    "asi_html", "budget_html", "cards_html", "coverage_html", "findings_html", "hints_html", "prose",
    "review_alerts_html",
]
