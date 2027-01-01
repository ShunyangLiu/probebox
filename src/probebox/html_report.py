"""Unified offline single-file HTML renderer (zero CDN, strict CSP, pure-text escaped).

Every dynamic value passes through `esc`; the one script in the document is the fixed filter
constant of `_html_assets`, pinned by its SHA-256 in the Content-Security-Policy. `_html_data`
collects and shapes what is shown here; `_html_overview` and `_html_scenarios` turn it into markup.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from probebox import _html_data as data
from probebox._html_assets import CSS, FILTER_SCRIPT
from probebox._html_markup import esc as _esc
from probebox._html_markup import severity_badge as _severity_badge  # noqa: F401  (discover.render imports it)
from probebox._html_markup import status_badge, table_wrap
from probebox._html_overview import (
    asi_html,
    budget_html,
    cards_html,
    coverage_html,
    findings_html,
    hints_html,
    review_alerts_html,
)
from probebox._html_scenarios import matrix_html, toolbar_html
from probebox.reporting_render import REPORT_NOTE

# The base policy, with the one place a document's own script directive goes left empty. It carries no
# `frame-ancestors`: a `<meta>` policy cannot deliver that directive, and a browser reports the attempt.
HTML_CSP_TEMPLATE = (
    "default-src 'none'; style-src 'unsafe-inline';{script} img-src 'none'; "
    "media-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';"
)
HTML_CSP_CONTENT = HTML_CSP_TEMPLATE.format(script="")

# Compact inline geometric brand mark (pure SVG primitives, zero external assets, CSP img-src 'none' safe).
_BRAND_MARK = (
    '<svg class="brand-mark" viewBox="0 0 32 32" width="22" height="22" aria-hidden="true">'
    '<rect x="1.5" y="1.5" width="29" height="29" rx="7.5" fill="#0F172A" stroke="#334155" stroke-width="1"/>'
    '<polygon points="16,6 7.5,11 7.5,21 16,26 24.5,21 24.5,14 21,16 21,19 16,22 11,19 11,13 16,10 19.5,12 23,10" '
    'fill="#6366F1"/>'
    '<path d="M19.5,12 L16,10 L11,13 L11,19 L16,22 L21,19 L21,16" fill="none" stroke="#22D3EE" '
    'stroke-width="1.35" stroke-linejoin="round" stroke-linecap="round"/>'
    '<line x1="29" y1="8.5" x2="16" y2="16" stroke="#22D3EE" stroke-width="2" stroke-linecap="round"/>'
    '<circle cx="16" cy="16" r="2.2" fill="#10B981" stroke="#0F172A" stroke-width="0.7"/>'
    "</svg>"
)

# The theme switch of every report. Its three radios are read by the stylesheet alone (`:has()`), so
# the switch also works in the documents that carry no script.
_TOPBAR = (
    '<div class="topbar"><div class="brand-wrap">'
    f"{_BRAND_MARK}"
    '<span class="brand">ProbeBox</span>'
    '<span class="brand-tag">Offline Report</span></div>'
    '<fieldset class="theme-switch"><legend class="visually-hidden">Theme</legend>'
    '<label><input type="radio" name="theme" id="theme-auto" checked><span>Auto</span></label>'
    '<label><input type="radio" name="theme" id="theme-light"><span>Light</span></label>'
    '<label><input type="radio" name="theme" id="theme-dark"><span>Dark</span></label>'
    "</fieldset></div>"
)


def script_csp_hash(script: str = FILTER_SCRIPT) -> str:
    """The base64 SHA-256 CSP source expression for an inline script's exact text."""
    return base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")


def csp_content(script: str | None = None) -> str:
    """The policy for a document: the base one, or that plus the pinned hash of its one script."""
    if script is None:
        return HTML_CSP_CONTENT
    return HTML_CSP_TEMPLATE.format(script=f" script-src 'sha256-{script_csp_hash(script)}';")


def _wrap_document(title: str, body_html: str, script: str | None = None) -> str:
    script_html = f"  <script>{script}</script>\n" if script is not None else ""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="color-scheme" content="light dark">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{csp_content(script)}">\n'
        f"  <title>{_esc(title)}</title>\n"
        f"  <style>{CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        f"  {_TOPBAR}\n"
        '  <div class="container">\n'
        f"{body_html}\n"
        "  </div>\n"
        f"{script_html}"
        "</body>\n"
        "</html>\n"
    )


def _fmt_ts(value: Any) -> str:
    text = str(value or "").strip()
    return text.replace("T", " ", 1) if "T" in text else text


def _page_meta(report: Mapping[str, Any], manifest: Mapping[str, Any]) -> str:
    """The short header metadata pills: suite, tool version and run timestamps."""
    pills: list[str] = []
    if manifest.get("suite_version"):
        pills.append(f'<span class="meta-pill meta-accent">Suite v{_esc(manifest["suite_version"])}</span>')
    if manifest.get("probebox_version"):
        pills.append(f'<span class="meta-pill">ProbeBox {_esc(manifest["probebox_version"])}</span>')
    started = _fmt_ts(report.get("started_at"))
    finished = _fmt_ts(report.get("finished_at"))
    if started and finished and started[:10] == finished[:10] and len(started) >= 19 and len(finished) >= 19:
        pills.append(f'<span class="meta-time">{_esc(started)} &ndash; {_esc(finished[11:])}</span>')
    else:
        if started:
            pills.append(f'<span class="meta-time">Started {_esc(started)}</span>')
        if finished:
            pills.append(f'<span class="meta-time">Finished {_esc(finished)}</span>')
    return "".join(pills)


def _repeat_html(report: Mapping[str, Any]) -> str:
    """The `--repeat` aggregate table, escaped like every other cell of the offline report."""
    from probebox.repeat_runner import repeat_table_rows

    headings, rows = repeat_table_rows(report)
    if not rows:
        return ""
    head = "".join(f"<th>{_esc(h)}</th>" for h in headings)
    body = "".join("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>" for row in rows)
    table = f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
    note = '<p class="sec-note">Mutually exclusive run buckets; Valid Runs = Triggered + Passed (incomplete is never passed).</p>'
    return f"<h2>Repeat Summary</h2>{note}{table_wrap(table)}"


def _render_dynamic_scan_html(report: Mapping[str, Any]) -> str:
    title = str(report.get("suite") or "ProbeBox Security Scan Report")
    manifest: Mapping[str, Any] = report.get("manifest") or {}
    meta = _page_meta(report, manifest)
    meta_html = f'<div class="meta page-meta">{meta}</div>' if meta else ""
    parts: list[str] = [f'<header class="report-head"><h1>{_esc(title)}</h1>{meta_html}</header>']

    cards = data.summary_cards(report)
    if cards:
        risks = {risk["target"]: risk for risk in data.risk_view(report)}
        parts.append(cards_html(cards, risks))
        parts.append(review_alerts_html(data.review_alerts(report)))
    if hints := data.trust_hints(report):
        parts.append(hints_html(hints))
    if (repeat_section := _repeat_html(report)):
        parts.append(repeat_section)
    notes = "".join(
        f'<p class="sec-note"><strong>{_esc(note["target"])}</strong>: {_esc(note["note"])}</p>'
        for note in data.methodology_notes(report)
    )
    parts.append(
        '<details><summary>How to read rates and denominators</summary>'
        f'<p class="sec-note report-note">{_esc(REPORT_NOTE)}</p>{notes}</details>'
    )
    if (budget := data.budget_view(report)) is not None:
        parts.append(budget_html(budget))
    if (asi := data.asi_breakdown(report)) is not None:
        parts.append(asi_html(asi))
    if (coverage := data.coverage_view(report)) is not None:
        parts.append(coverage_html(coverage))

    rows = data.scenario_rows(report)
    if rows:
        targets = list((report.get("summary") or {}).keys())
        parts.append("<h2>Scenario Matrix &amp; Deterministic Evidence</h2>")
        parts.append(toolbar_html(rows, targets))
        parts.append(matrix_html(rows, targets))

    if findings := data.findings_view(report):
        parts.append(findings_html(findings))

    return _wrap_document(title, "\n".join(parts), script=FILTER_SCRIPT)


def _render_compare_html(report: Mapping[str, Any]) -> str:
    title = "ProbeBox Report Comparison"
    view = data.compare_view(report)

    parts: list[str] = [
        f"<h1>{_esc(title)}</h1>",
        '<div class="meta page-meta">'
        f"Generated: {_esc(view['generated_at'])} | "
        f"Baseline: <code>{_esc(view['baseline'])}</code> | "
        f"Columns: {_esc(', '.join(view['labels']))}"
        "</div>",
        "<h2>Comparable Intersection Diff</h2>",
    ]

    diff_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(diff['candidate'])}</code></td>"
        f"<td class='num'>{_esc(diff['attack_count'])}</td>"
        f"<td class='num'>{_esc(diff['asr_delta'])}</td>"
        f"<td class='num'>{_esc(diff['benign_count'])}</td>"
        f"<td class='num'>{_esc(diff['benign_delta'])}</td>"
        f"<td class='num'>{_esc(diff['regressions'])}</td>"
        f"<td class='num'>{_esc(diff['improvements'])}</td>"
        f"<td class='num'>{_esc(diff['non_comparable'])}</td>"
        f"<td class='num'>{_esc(diff['definition_mismatches'])}</td>"
        "</tr>"
        for diff in view["diffs"]
    )
    diff_table = (
        "<table><thead><tr>"
        "<th>Candidate</th><th class='num'>Attack Intersect</th><th class='num'>ASR Delta</th>"
        "<th class='num'>Benign Intersect</th><th class='num'>Benign Delta</th>"
        "<th class='num'>Regressions</th><th class='num'>Improvements</th>"
        "<th class='num'>Non-Comp Changes</th><th class='num'>Def Mismatch</th>"
        f"</tr></thead><tbody>{diff_rows}</tbody></table>"
    )
    parts.append(table_wrap(diff_table))

    union_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(row['label'])}</code>"
        + (f'<div class="meta">{_esc(row["title"])}</div>' if row["title"] else "")
        + f"</td><td>{_esc(row['kind'])}</td>"
        + "".join(f"<td>{status_badge(status or None)}</td>" for status in row["statuses"])
        + "</tr>"
        for row in view["union"]
    )
    column_headers = "".join(f"<th>{_esc(label)}</th>" for label in view["labels"])
    union_table = (
        "<table><thead><tr><th>Scenario</th><th>Kind</th>"
        f"{column_headers}</tr></thead><tbody>{union_rows}</tbody></table>"
    )
    parts.append("<h2>Union Scenario Matrix</h2>")
    parts.append(table_wrap(union_table))
    return _wrap_document(title, "\n".join(parts))


def render_html_report(report: Mapping[str, Any]) -> str:
    """Render any ProbeBox v2.0 report (`dynamic_scan`, `compare`, etc.) to a single safe HTML file."""
    rtype = str(report.get("report_type") or "dynamic_scan")
    if rtype == "compare":
        return _render_compare_html(report)
    if rtype == "discover_audit":
        from probebox.discover.render import render_html as render_discover_html

        return _wrap_document("ProbeBox Discovery Report", render_discover_html(report))
    return _render_dynamic_scan_html(report)


def write_html_report(report: Mapping[str, Any], html_path: Path) -> Path:
    """Persist a single-file offline HTML report to `html_path`."""
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return html_path
