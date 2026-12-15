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
)
from probebox._html_scenarios import matrix_html, toolbar_html

# The base policy, with the one place a document's own script directive goes left empty. It carries no
# `frame-ancestors`: a `<meta>` policy cannot deliver that directive, and a browser reports the attempt.
HTML_CSP_TEMPLATE = (
    "default-src 'none'; style-src 'unsafe-inline';{script} img-src 'none'; "
    "media-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';"
)
HTML_CSP_CONTENT = HTML_CSP_TEMPLATE.format(script="")

# The theme switch of every report. Its three radios are read by the stylesheet alone (`:has()`), so
# the switch also works in the documents that carry no script.
_TOPBAR = (
    '<div class="topbar"><span class="brand">ProbeBox &middot; offline report</span>'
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


def _page_meta(report: Mapping[str, Any], manifest: Mapping[str, Any]) -> str:
    """The short header line: suite, tool version and run bounds; nothing a reader has to decode."""
    bits: list[str] = []
    if manifest.get("suite_version"):
        bits.append(f"Suite v{manifest['suite_version']}")
    if manifest.get("probebox_version"):
        bits.append(f"ProbeBox {manifest['probebox_version']}")
    if report.get("started_at"):
        bits.append(f"Started {report['started_at']}")
    if report.get("finished_at"):
        bits.append(f"Finished {report['finished_at']}")
    return " &middot; ".join(_esc(bit) for bit in bits)


def _render_dynamic_scan_html(report: Mapping[str, Any]) -> str:
    title = str(report.get("suite") or "ProbeBox Security Scan Report")
    manifest: Mapping[str, Any] = report.get("manifest") or {}
    parts: list[str] = [f"<h1>{_esc(title)}</h1>"]
    meta = _page_meta(report, manifest)
    if meta:
        parts.append(f'<div class="meta page-meta">{meta}</div>')

    cards = data.summary_cards(report)
    if cards:
        risks = {risk["target"]: risk for risk in data.risk_view(report)}
        parts.append(cards_html(cards, risks))
    if hints := data.trust_hints(report):
        parts.append(hints_html(hints))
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
