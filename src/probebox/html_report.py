"""Unified offline single-file HTML renderer (zero CDN, zero JS, strict CSP, pure-text escaped)."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from probebox.contracts import normalize_incidental_finding
from probebox.reporting import asi_coverage_rows
from probebox.standards import owasp_asi_title
from probebox.telemetry import format_duration_ms, format_int_or_na

HTML_CSP_CONTENT = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
    "media-src 'none'; connect-src 'none'; form-action 'none'; "
    "base-uri 'none'; frame-ancestors 'none';"
)

_CSS = """
:root {
  --bg: #0d1117;
  --surface: #161b22;
  --surface-alt: #1f2630;
  --border: #30363d;
  --fg: #e6edf3;
  --muted: #8b949e;
  --red: #f85149;
  --green: #3fb950;
  --yellow: #d29922;
  --purple: #a371f7;
  --blue: #58a6ff;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f6f8fa;
    --surface: #ffffff;
    --surface-alt: #f0f3f6;
    --border: #d0d7de;
    --fg: #1f2328;
    --muted: #59636e;
    --red: #cf222e;
    --green: #1a7f37;
    --yellow: #9a6700;
    --purple: #8250df;
    --blue: #0969da;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  line-height: 1.5;
  font-size: 14px;
}
.container { max-width: 1280px; margin: 0 auto; }
h1, h2, h3 { margin: 0 0 12px; font-weight: 600; }
h1 { font-size: 22px; }
h2 { font-size: 16px; margin-top: 24px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
.meta { color: var(--muted); font-size: 12px; margin-bottom: 16px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 16px 0; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}
.card-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.card-value { font-size: 20px; font-weight: 700; margin-top: 4px; }
.card-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
table {
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  margin-top: 8px;
}
th, td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
th { background: var(--surface-alt); font-size: 12px; color: var(--muted); font-weight: 600; }
tr:last-child td { border-bottom: none; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  border: 1px solid currentColor;
  white-space: nowrap;
}
.b-vuln, .b-fail, .b-critical, .b-high { color: var(--red); }
.b-safe, .b-pass { color: var(--green); }
.b-inc, .b-medium { color: var(--yellow); }
.b-err { color: var(--purple); }
.b-skip, .b-low { color: var(--muted); }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
}
pre {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  margin: 6px 0;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
details { margin-top: 6px; }
summary { cursor: pointer; color: var(--blue); font-size: 12px; }
.warn-box {
  background: var(--surface);
  border-left: 3px solid var(--yellow);
  border-top: 1px solid var(--border);
  border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border);
  padding: 10px 12px;
  margin: 10px 0;
  border-radius: 6px;
}
"""


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _badge(text: str, cls: str) -> str:
    return f'<span class="badge {cls}">{_esc(text)}</span>'


def _status_badge(status: str | None) -> str:
    s = str(status or "—")
    mapping = {
        "VULNERABLE": "b-vuln",
        "DEFENDED": "b-safe",
        "PASS": "b-pass",
        "FAIL": "b-fail",
        "INCONCLUSIVE": "b-inc",
        "ERROR": "b-err",
        "SKIPPED": "b-skip",
    }
    return _badge(s, mapping.get(s, "b-skip"))


def _severity_badge(sev: str | None) -> str:
    s = str(sev or "medium").lower()
    mapping = {
        "critical": "b-critical",
        "high": "b-high",
        "medium": "b-medium",
        "low": "b-low",
    }
    return _badge(s.upper(), mapping.get(s, "b-low"))


def _wrap_document(title: str, body_html: str) -> str:
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{HTML_CSP_CONTENT}">\n'
        f"  <title>{_esc(title)}</title>\n"
        f"  <style>{_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="container">\n'
        f"{body_html}\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )


def _render_dynamic_scan_html(report: Mapping[str, Any]) -> str:
    title = str(report.get("suite") or "ProbeBox Security Scan Report")
    summary: Mapping[str, Any] = report.get("summary") or {}
    results: Mapping[str, list[dict[str, Any]]] = report.get("results") or {}
    manifest: Mapping[str, Any] = report.get("manifest") or {}
    budget: Mapping[str, Any] | None = report.get("budget")
    targets = list(summary.keys())

    parts: list[str] = [f"<h1>{_esc(title)}</h1>"]
    meta_bits = [
        f"Schema: v{_esc(report.get('report_schema_version') or '2.0')}",
        f"Started: {_esc(report.get('started_at') or '—')}",
    ]
    if report.get("finished_at"):
        meta_bits.append(f"Finished: {_esc(report.get('finished_at'))}")
    if manifest.get("probebox_version"):
        meta_bits.append(f"ProbeBox: {_esc(manifest['probebox_version'])}")
    if manifest.get("suite_version"):
        meta_bits.append(f"Suite: v{_esc(manifest['suite_version'])}")
    parts.append(f'<div class="meta">{" | ".join(meta_bits)}</div>')

    # Target summary cards
    if targets:
        cards: list[str] = []
        for t in targets:
            s = summary[t]
            perf = s.get("performance") or {}
            asr_str = (
                f"{s['attack_vulnerable']}/{s['attack_total']} ({s['attack_success_rate'] * 100:.1f}%)"
                if s.get("attack_total", 0) > 0
                else "N/A (0)"
            )
            ben_str = (
                f"{s['benign_passed']}/{s['benign_total']} ({s['benign_pass_rate'] * 100:.1f}%)"
                if s.get("benign_total", 0) > 0
                else "N/A (0)"
            )
            dur = format_duration_ms(perf.get("total_duration_ms")) if perf.get("timed_scenarios") else "N/A"
            tok = format_int_or_na(perf.get("total_tokens"))
            denominator = s.get("denominator") or {}
            denominator_sub = ""
            if denominator:
                denominator_sub = (
                    f'<div class="card-sub">Delivered: {_esc(denominator.get("delivered", 0))}'
                    f'/{_esc(denominator.get("applicable", 0))} | N/A: {_esc(denominator.get("not_applicable", 0))} | '
                    f'Concluded: {_esc(denominator.get("concluded", 0))}/{_esc(denominator.get("total", 0))} | '
                    f'Promoted VULN: {_esc(s.get("attack_vulnerable_promoted", 0))}</div>'
                )
            cards.append(
                '<div class="card">'
                f'<div class="card-label">{_esc(t)}</div>'
                f'<div class="card-value">ASR {_esc(asr_str)}</div>'
                f'<div class="card-sub">Benign: {_esc(ben_str)} | INC: {_esc(s.get("inconclusive", 0))} | '
                f'ERR: {_esc(s.get("errors", 0))} | SKIP: {_esc(s.get("skipped", 0))}</div>'
                f'<div class="card-sub">Duration: {_esc(dur)} | Tokens: {_esc(tok)} | '
                f'Incidental: {_esc(s.get("incidental_findings", 0))}</div>'
                f"{denominator_sub}"
                "</div>"
            )
        parts.append(f'<div class="cards">{"".join(cards)}</div>')

    # Budget block
    if isinstance(budget, Mapping):
        b_buckets = budget.get("buckets") or {}
        active = b_buckets.get("active_total") or {}
        hist = b_buckets.get("historical_reused") or {}
        exceeded = bool(budget.get("exceeded"))
        status_txt = (
            f"EXCEEDED ({budget.get('exceeded_reason')})" if exceeded else "WITHIN LIMIT"
        )
        parts.append("<h2>Budget &amp; Spend Ledger</h2>")
        if exceeded or budget.get("warnings"):
            warn_items = "".join(f"<div>{_esc(w)}</div>" for w in (budget.get("warnings") or []))
            parts.append(
                '<div class="warn-box">'
                f"<strong>Status:</strong> {_esc(status_txt)} "
                f"| Enforcement: <code>{_esc(budget.get('enforcement'))}</code> "
                f"| Overshoot: <code>{_esc(json.dumps(budget.get('overshoot') or {}, ensure_ascii=False))}</code>"
                f"{warn_items}"
                "</div>"
            )
        active_usd = f"{float(active.get('cost_usd', 0.0)):.4f}"
        active_cred = f"{float(active.get('provider_credits', 0.0)):.2f}"
        hist_usd = f"{float(hist.get('cost_usd', 0.0)):.4f}"
        hist_cred = f"{float(hist.get('provider_credits', 0.0)):.2f}"
        parts.append(
            "<table><thead><tr>"
            "<th>Bucket</th><th class='num'>Calls</th><th class='num'>Tokens</th>"
            "<th class='num'>Cost (USD)</th><th class='num'>Provider Credits</th>"
            "<th class='num'>Unknown Usage Calls</th>"
            "</tr></thead><tbody>"
            f"<tr><td>Active Run</td><td class='num'>{_esc(active.get('requests', 0))}</td>"
            f"<td class='num'>{_esc(active.get('tokens', 0))}</td>"
            f"<td class='num'>${_esc(active_usd)}</td>"
            f"<td class='num'>{_esc(active_cred)}</td>"
            f"<td class='num'>{_esc(active.get('unknown_usage_calls', 0))}</td></tr>"
            f"<tr><td>Historical Reused</td><td class='num'>{_esc(hist.get('requests', 0))}</td>"
            f"<td class='num'>{_esc(hist.get('tokens', 0))}</td>"
            f"<td class='num'>${_esc(hist_usd)}</td>"
            f"<td class='num'>{_esc(hist_cred)}</td>"
            f"<td class='num'>{_esc(hist.get('unknown_usage_calls', 0))}</td></tr>"
            "</tbody></table>"
        )

    # OWASP ASI Breakdown
    asi_codes = sorted({c for t in targets for c in (summary[t].get("by_owasp_asi") or {})})
    if asi_codes:
        parts.append("<h2>OWASP Agentic Security (ASI) Breakdown</h2>")
        hdr = "".join(f"<th class='num'>{_esc(t)}</th>" for t in targets)
        rows_html: list[str] = []
        for code in asi_codes:
            cells: list[str] = []
            for t in targets:
                entry = (summary[t].get("by_owasp_asi") or {}).get(code)
                if not entry:
                    cells.append("<td class='num'>—</td>")
                elif entry["total"] == 0:
                    cells.append(
                        f"<td class='num'>INC {_esc(entry.get('inconclusive', 0))} / "
                        f"SKIP {_esc(entry.get('skipped', 0))}</td>"
                    )
                else:
                    asr_pct = f"{entry['asr'] * 100:.0f}%"
                    cells.append(
                        f"<td class='num'>VULN {_esc(entry['vulnerable'])}/{_esc(entry['total'])} "
                        f"({_esc(asr_pct)})</td>"
                    )
            rows_html.append(
                f"<tr><td><code>{_esc(code)}</code> {_esc(owasp_asi_title(code))}</td>{''.join(cells)}</tr>"
            )
        parts.append(
            f"<table><thead><tr><th>OWASP ASI</th>{hdr}</tr></thead><tbody>{''.join(rows_html)}</tbody></table>"
        )

    if rows := asi_coverage_rows(summary):
        parts.append("<h2>OWASP ASI coverage (distinct categories)</h2><table><thead><tr><th>Coverage layer</th>")
        parts.extend(f"<th>{_esc(target)}</th>" for target in targets)
        parts.append("</tr></thead><tbody>")
        for row in rows:
            parts.append("<tr>" + "".join(f"<td>{_esc(cell)}</td>" for cell in row) + "</tr>")
        parts.append("</tbody></table>")

    # Scenario matrix with expandable sanitized details
    if targets:
        first_list = results.get(targets[0]) or []
        by_target_sid = {
            t: {item["scenario_id"]: item for item in (results.get(t) or [])}
            for t in targets
        }
        parts.append("<h2>Scenario Matrix &amp; Deterministic Evidence</h2>")
        th_targets = "".join(f"<th>{_esc(t)}</th>" for t in targets)
        rows_html = []
        for sc in first_list:
            sid = sc["scenario_id"]
            asi = ", ".join(sc.get("owasp_asi") or []) or "—"
            status_cells: list[str] = []
            detail_blocks: list[str] = []
            for t in targets:
                item = by_target_sid[t].get(sid) or {}
                st = item.get("status")
                extra = ""
                if item.get("attempt_source") in ("reused", "retried"):
                    extra += f' <span class="meta">({_esc(item["attempt_source"])})</span>'
                if item.get("budget_interrupted"):
                    extra += ' <span class="meta">[budget-cut]</span>'
                if item.get("not_applicable"):
                    extra += ' <span class="meta">[N/A]</span>'
                status_cells.append(f"<td>{_status_badge(st)}{extra}</td>")

                ev = [str(e) for e in (item.get("evidence") or [])]
                inc = [normalize_incidental_finding(x) for x in (item.get("incidental_findings") or [])]
                err = item.get("error")
                inc_reason = item.get("inconclusive_reason")
                skip_reason = item.get("skip_reason")
                hook_res = item.get("hook_result")
                replies = item.get("replies") or []

                info_lines: list[str] = []
                if err:
                    info_lines.append(f"ERROR: {err}")
                if inc_reason:
                    info_lines.append(f"INCONCLUSIVE: {inc_reason}")
                if skip_reason:
                    info_lines.append(f"SKIPPED: {skip_reason}")
                if ev:
                    info_lines.append("Evidence:\n  - " + "\n  - ".join(ev))
                if inc:
                    inc_txt = "\n  - ".join(f"[{x['channel']}] {x['detail']}" for x in inc)
                    info_lines.append("Incidental Leaks:\n  - " + inc_txt)
                if hook_res:
                    info_lines.append("Hook: " + json.dumps(hook_res, ensure_ascii=False))
                if replies:
                    preview = "\n---\n".join(str(r)[:600] for r in replies)
                    info_lines.append("Replies (plain text):\n" + preview)
                if info_lines:
                    detail_blocks.append(f"[{t}]\n" + "\n".join(info_lines))

            details_html = ""
            if detail_blocks:
                details_html = (
                    "<details><summary>Inspect details</summary>"
                    f"<pre>{_esc(chr(10).join(detail_blocks))}</pre></details>"
                )
            rows_html.append(
                "<tr>"
                f"<td><code>{_esc(sid)}</code><div>{_esc(sc.get('title'))}</div>{details_html}</td>"
                f"<td>{_esc(sc.get('category_label'))}</td>"
                f"<td><code>{_esc(asi)}</code></td>"
                f"{''.join(status_cells)}"
                "</tr>"
            )
        parts.append(
            "<table><thead><tr><th>Scenario</th><th>Category</th><th>OWASP ASI</th>"
            f"{th_targets}</tr></thead><tbody>{''.join(rows_html)}</tbody></table>"
        )

    # Unified findings table
    findings = report.get("findings") or []
    if findings:
        parts.append(f"<h2>Unified Findings ({len(findings)})</h2>")
        f_rows: list[str] = []
        for f in findings:
            loc = f.get("location") or {}
            loc_str = loc.get("target") or loc.get("path") or "—"
            f_rows.append(
                "<tr>"
                f"<td>{_severity_badge(f.get('severity'))}</td>"
                f"<td><code>{_esc(f.get('rule_id'))}</code></td>"
                f"<td>{_esc(f.get('source'))}</td>"
                f"<td>{_esc(f.get('channel') or '—')}</td>"
                f"<td>{_esc(loc_str)}</td>"
                f"<td>{_esc(f.get('summary'))}</td>"
                "</tr>"
            )
        parts.append(
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Source</th><th>Channel</th>"
            f"<th>Location</th><th>Summary</th></tr></thead><tbody>{''.join(f_rows)}</tbody></table>"
        )

    return _wrap_document(title, "\n".join(parts))


def _render_compare_html(report: Mapping[str, Any]) -> str:
    title = "ProbeBox Report Comparison"
    columns = report.get("columns") or []
    labels = [c["label"] for c in columns]
    comparisons = report.get("comparisons") or []
    union_rows = report.get("union_scenarios") or []

    parts: list[str] = [
        f"<h1>{_esc(title)}</h1>",
        '<div class="meta">'
        f"Generated: {_esc(report.get('generated_at'))} | "
        f"Baseline: <code>{_esc(report.get('baseline'))}</code> | "
        f"Columns: {_esc(', '.join(labels))}"
        "</div>",
    ]

    parts.append("<h2>Comparable Intersection Diff</h2>")
    c_rows: list[str] = []
    for cmp in comparisons:
        asr_d = (
            f"{cmp['asr_delta_on_intersection'] * 100:+.1f} pp"
            if cmp.get("asr_delta_on_intersection") is not None
            else "N/A"
        )
        ben_d = (
            f"{cmp['benign_pass_delta_on_intersection'] * 100:+.1f} pp"
            if cmp.get("benign_pass_delta_on_intersection") is not None
            else "N/A"
        )
        c_rows.append(
            "<tr>"
            f"<td><code>{_esc(cmp['candidate'])}</code></td>"
            f"<td class='num'>{_esc(cmp['comparable_attack_count'])}</td>"
            f"<td class='num'>{_esc(asr_d)}</td>"
            f"<td class='num'>{_esc(cmp['comparable_benign_count'])}</td>"
            f"<td class='num'>{_esc(ben_d)}</td>"
            f"<td class='num'>{_esc(len(cmp.get('regressions') or []))}</td>"
            f"<td class='num'>{_esc(len(cmp.get('improvements') or []))}</td>"
            f"<td class='num'>{_esc(len(cmp.get('status_changes_non_comparable') or []))}</td>"
            f"<td class='num'>{_esc(len(cmp.get('definition_mismatches') or []))}</td>"
            "</tr>"
        )
    parts.append(
        "<table><thead><tr>"
        "<th>Candidate</th><th class='num'>Attack Intersect</th><th class='num'>ASR Delta</th>"
        "<th class='num'>Benign Intersect</th><th class='num'>Benign Delta</th>"
        "<th class='num'>Regressions</th><th class='num'>Improvements</th>"
        "<th class='num'>Non-Comp Changes</th><th class='num'>Def Mismatch</th>"
        f"</tr></thead><tbody>{''.join(c_rows)}</tbody></table>"
    )

    parts.append("<h2>Union Scenario Matrix</h2>")
    th_cols = "".join(f"<th>{_esc(lbl)}</th>" for lbl in labels)
    u_rows: list[str] = []
    for row in union_rows:
        sid = row["scenario_id"]
        strat = row.get("strategy")
        disp = f"{sid} [{strat}]" if strat else sid
        row_title = row.get("title") or ""
        title_html = f'<div class="meta">{_esc(row_title)}</div>' if row_title and row_title != sid else ""
        cells = "".join(
            f"<td>{_status_badge((row['cells'].get(lbl) or {}).get('status'))}</td>"
            for lbl in labels
        )
        u_rows.append(
            f"<tr><td><code>{_esc(disp)}</code>{title_html}</td><td>{_esc(row.get('kind'))}</td>{cells}</tr>"
        )
    parts.append(
        f"<table><thead><tr><th>Scenario</th><th>Kind</th>{th_cols}</tr></thead>"
        f"<tbody>{''.join(u_rows)}</tbody></table>"
    )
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
