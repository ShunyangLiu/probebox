"""Stylesheet of the offline HTML report (static, report-independent, zero external resources)."""

from __future__ import annotations

CSS = """
/* Palette. Dark is the base (aligned with ProbeBox site); light-dark() follows the topbar switch or OS. */
:root {
  color-scheme: dark;
  --bg: #070c18; --surface: #0f172a; --surface-alt: #162036; --surface-recessed: #0b1222;
  --surface-hover: #1c2a44; --border: rgba(148, 163, 184, 0.16); --border-strong: rgba(148, 163, 184, 0.28);
  --fg: #f1f5f9; --muted: #94a3b8; --faint: #64748b;
  --accent: #818cf8; --accent-fg: #070c18; --probe: #22d3ee;
  --red: #fb7185; --green: #34d399; --teal: #2dd4bf; --yellow: #fbbf24; --orange: #fb923c;
  --purple: #c084fc; --neutral: #94a3b8;
  --red-dim: rgba(251, 113, 133, 0.12); --red-border: rgba(251, 113, 133, 0.34);
  --red-soft: #1d1424; --green-soft: #0e1e26; --yellow-soft: #1e1a1b;
  --green-dim: rgba(52, 211, 153, 0.11); --green-border: rgba(52, 211, 153, 0.30);
  --teal-dim: rgba(45, 212, 191, 0.12); --teal-border: rgba(45, 212, 191, 0.30);
  --yellow-dim: rgba(251, 191, 36, 0.13); --yellow-border: rgba(251, 191, 36, 0.32);
  --orange-dim: rgba(251, 146, 60, 0.13); --orange-border: rgba(251, 146, 60, 0.34);
  --purple-dim: rgba(192, 132, 252, 0.13); --purple-border: rgba(192, 132, 252, 0.32);
  --accent-dim: rgba(129, 140, 248, 0.14); --accent-border: rgba(129, 140, 248, 0.34);
  --neutral-dim: rgba(148, 163, 184, 0.12); --neutral-border: rgba(148, 163, 184, 0.26);
  --shadow: 0 1px 2px rgba(0, 0, 0, 0.45), 0 6px 18px rgba(0, 0, 0, 0.26);
  --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
  --focus: 0 0 0 3px rgba(129, 140, 248, 0.32);
  --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
@supports (color: light-dark(black, white)) {
  :root {
    color-scheme: light dark;
    --bg: light-dark(#f6f8fb, #070c18);
    --surface: light-dark(#ffffff, #0f172a);
    --surface-alt: light-dark(#f1f5f9, #162036);
    --surface-recessed: light-dark(#f8fafc, #0b1222);
    --surface-hover: light-dark(#eef2f7, #1c2a44);
    --border: light-dark(#e2e8f0, rgba(148, 163, 184, 0.16));
    --border-strong: light-dark(#cbd5e1, rgba(148, 163, 184, 0.28));
    --fg: light-dark(#0f172a, #f1f5f9);
    --muted: light-dark(#475569, #94a3b8);
    --faint: light-dark(#64748b, #64748b);
    --accent: light-dark(#4f46e5, #818cf8);
    --accent-fg: light-dark(#ffffff, #070c18);
    --probe: light-dark(#0891b2, #22d3ee);
    --red: light-dark(#dc2626, #fb7185);
    --green: light-dark(#059669, #34d399);
    --teal: light-dark(#0d9488, #2dd4bf);
    --yellow: light-dark(#b45309, #fbbf24);
    --orange: light-dark(#ea580c, #fb923c);
    --purple: light-dark(#7c3aed, #c084fc);
    --neutral: light-dark(#64748b, #94a3b8);
    --red-dim: light-dark(rgba(220, 38, 38, 0.07), rgba(251, 113, 133, 0.12));
    --red-border: light-dark(rgba(220, 38, 38, 0.24), rgba(251, 113, 133, 0.34));
    --red-soft: light-dark(#fff5f5, #1d1424);
    --green-soft: light-dark(#f2fbf6, #0e1e26);
    --yellow-soft: light-dark(#fffbeb, #1e1a1b);
    --green-dim: light-dark(rgba(5, 150, 105, 0.07), rgba(52, 211, 153, 0.11));
    --green-border: light-dark(rgba(5, 150, 105, 0.24), rgba(52, 211, 153, 0.30));
    --teal-dim: light-dark(rgba(13, 148, 136, 0.08), rgba(45, 212, 191, 0.12));
    --teal-border: light-dark(rgba(13, 148, 136, 0.26), rgba(45, 212, 191, 0.30));
    --yellow-dim: light-dark(rgba(180, 83, 9, 0.09), rgba(251, 191, 36, 0.13));
    --yellow-border: light-dark(rgba(180, 83, 9, 0.26), rgba(251, 191, 36, 0.32));
    --orange-dim: light-dark(rgba(234, 88, 12, 0.09), rgba(251, 146, 60, 0.13));
    --orange-border: light-dark(rgba(234, 88, 12, 0.28), rgba(251, 146, 60, 0.34));
    --purple-dim: light-dark(rgba(124, 58, 237, 0.09), rgba(192, 132, 252, 0.13));
    --purple-border: light-dark(rgba(124, 58, 237, 0.26), rgba(192, 132, 252, 0.32));
    --accent-dim: light-dark(rgba(79, 70, 229, 0.08), rgba(129, 140, 248, 0.14));
    --accent-border: light-dark(rgba(79, 70, 229, 0.25), rgba(129, 140, 248, 0.34));
    --neutral-dim: light-dark(rgba(100, 116, 139, 0.09), rgba(148, 163, 184, 0.12));
    --neutral-border: light-dark(rgba(100, 116, 139, 0.24), rgba(148, 163, 184, 0.26));
    --shadow: light-dark(0 1px 2px rgba(15, 23, 42, 0.04), 0 1px 2px rgba(0, 0, 0, 0.45));
    --shadow-sm: light-dark(0 1px 2px rgba(15, 23, 42, 0.04), 0 1px 2px rgba(0, 0, 0, 0.35));
    --focus: light-dark(0 0 0 3px rgba(79, 70, 229, 0.22), 0 0 0 3px rgba(129, 140, 248, 0.32));
  }
  :root:has(#theme-light:checked) { color-scheme: light; }
  :root:has(#theme-dark:checked) { color-scheme: dark; }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, Helvetica, Arial, sans-serif;
  line-height: 1.5;
  font-size: 14px;
  -webkit-font-smoothing: antialiased;
}
html { scroll-padding-top: 72px; }
.container { max-width: 1280px; margin: 0 auto; padding: 24px 24px 56px; }
.topbar {
  position: sticky; top: 0; z-index: 20;
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 10px calc(max(0px, (100% - 1280px) / 2) + 24px);
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  box-shadow: var(--shadow-sm);
}
.brand-wrap { display: inline-flex; align-items: center; gap: 9px; min-width: 0; }
.brand-mark { flex: none; display: block; border-radius: 6px; }
.brand { font-size: 14px; font-weight: 700; letter-spacing: -0.02em; color: var(--fg); }
.brand-tag {
  padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 600;
  color: var(--muted); background: var(--surface-alt); border: 1px solid var(--border);
}
.theme-switch {
  flex: none; display: inline-flex; margin: 0; padding: 3px; gap: 2px;
  border: 1px solid var(--border); border-radius: 999px; background: var(--surface-alt);
}
.theme-switch label { position: relative; display: inline-flex; }
.theme-switch input { position: absolute; inset: 0; margin: 0; opacity: 0; cursor: pointer; }
.theme-switch span { padding: 3px 11px; border-radius: 999px; font-size: 12px; font-weight: 500; color: var(--muted); transition: background 0.15s, color 0.15s; }
.theme-switch input:checked + span { background: var(--surface); color: var(--fg); font-weight: 600; box-shadow: var(--shadow-sm); }
.theme-switch input:focus-visible + span { outline: 2px solid var(--accent); outline-offset: 1px; }
.visually-hidden { position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }
h1, h2, h3, h4 { margin: 0 0 10px; font-weight: 700; line-height: 1.25; }
h1 { font-size: 26px; letter-spacing: -0.025em; }
h2 { font-size: 16px; letter-spacing: -0.015em; margin: 30px 0 10px; padding-bottom: 0; border-bottom: 0; color: var(--fg); }
h3 { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin: 14px 0 6px; }
h4 { margin: 0 0 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.report-head { margin-bottom: 20px; }
.report-head h1 { margin-bottom: 8px; }
.meta { color: var(--muted); font-size: 12px; }
.page-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; overflow-wrap: anywhere; }
.meta-pill {
  display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 6px;
  font-size: 12px; font-weight: 600; color: var(--muted);
  background: var(--surface); border: 1px solid var(--border);
}
.meta-pill.meta-accent { color: var(--accent); background: var(--accent-dim); border-color: var(--accent-border); }
.meta-time { color: var(--faint); font-size: 12px; font-variant-numeric: tabular-nums; margin-left: 2px; }
.sec-head { margin: 28px 0 10px; }
.sec-head h2 { margin: 0 0 3px; }
.sec-note { margin: 0; font-size: 12.5px; color: var(--faint); }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 16px; margin: 16px 0; }
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 14px; padding: 18px 20px; box-shadow: var(--shadow);
}
.target-card { border-top: 3px solid var(--border-strong); display: flex; flex-direction: column; gap: 14px; }
.target-card:has(.metrics .metric:first-child.tone-bad) { border-top-color: var(--red); }
.target-card:has(.metrics .metric:first-child.tone-good) { border-top-color: var(--green); }
.card-top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.card-label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); overflow-wrap: anywhere; }
.target-card .card-label {
  font-family: var(--mono); font-size: 14.5px; font-weight: 700; text-transform: none;
  letter-spacing: -0.01em; color: var(--fg);
}
.target-pill {
  display: inline-flex; align-items: center; gap: 6px; padding: 2px 10px; border-radius: 999px;
  font-size: 11.5px; font-weight: 600; border: 1px solid var(--border); background: var(--surface-alt); color: var(--muted);
}
.target-pill::before { content: ""; width: 6px; height: 6px; border-radius: 999px; background: currentColor; }
.target-pill.tone-bad { color: var(--red); background: var(--red-dim); border-color: var(--red-border); }
.target-pill.tone-good { color: var(--green); background: var(--green-dim); border-color: var(--green-border); }
.target-pill.tone-warn { color: var(--yellow); background: var(--yellow-soft); border-color: var(--yellow-border); }
.target-pill.tone-none { color: var(--faint); }
.card-value { margin-top: 4px; font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; }
.card-value small { font-size: 12px; font-weight: 600; color: var(--muted); }
.metrics {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 1px; background: var(--border); border: 1px solid var(--border);
  border-radius: 10px; overflow: hidden;
}
.metric { padding: 12px 14px; background: var(--surface-recessed); }
.metric-name { font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
.metric-value {
  margin-top: 4px; display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px;
  font-size: 24px; font-weight: 800; line-height: 1.15; letter-spacing: -0.025em;
  font-variant-numeric: tabular-nums; overflow-wrap: anywhere;
}
.metric-rate { font-size: 26px; font-weight: 800; letter-spacing: -0.03em; }
.metric-ratio {
  font-family: var(--mono); font-size: 12.5px; font-weight: 600; padding: 1px 7px; border-radius: 6px;
  background: var(--surface); border: 1px solid var(--border); color: var(--muted);
}
.metric-cap { margin-top: 4px; font-size: 11px; color: var(--faint); }
.metric.tone-bad { background: var(--red-soft); }
.metric.tone-bad .metric-value { color: var(--red); }
.metric.tone-bad .metric-ratio { color: var(--red); border-color: var(--red-border); background: var(--surface); }
.metric.tone-good { background: var(--green-soft); }
.metric.tone-good .metric-value { color: var(--green); }
.metric.tone-good .metric-ratio { color: var(--green); border-color: var(--green-border); background: var(--surface); }
.metric.tone-warn { background: var(--yellow-soft); }
.metric.tone-warn .metric-value { color: var(--yellow); }
.metric.tone-warn .metric-ratio { color: var(--yellow); border-color: var(--yellow-border); }
.metric.tone-none .metric-value { color: var(--faint); font-size: 17px; font-weight: 600; }
.risk-wrap { display: flex; flex-direction: column; gap: 6px; }
.risk-head { display: flex; align-items: center; justify-content: space-between; font-size: 11px; color: var(--faint); }
.risk-title { font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; }
.risk-total { font-variant-numeric: tabular-nums; font-weight: 600; color: var(--muted); }
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px 12px; margin: 10px 0 0; }
.stats dt { font-size: 11px; font-weight: 600; color: var(--faint); }
.stats dd { margin: 2px 0 0; font-size: 14px; font-weight: 700; color: var(--fg); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.target-card .stats {
  grid-template-columns: repeat(auto-fit, minmax(112px, 1fr));
  margin: 0; padding-top: 12px; border-top: 1px solid var(--border);
}
.stat-note { display: block; margin-top: 1px; font-size: 10.5px; color: var(--faint); }
.risk {
  margin: 16px 0; padding: 14px 16px; background: var(--surface);
  border: 1px solid var(--border); border-radius: 12px; box-shadow: var(--shadow);
}
.risk-row {
  display: grid; grid-template-columns: minmax(110px, 150px) 1fr;
  grid-template-areas: "label bar" ". legend"; gap: 6px 14px; align-items: center;
}
.risk-row + .risk-row { margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--border); }
.risk-label { grid-area: label; font-size: 12px; font-weight: 600; overflow-wrap: anywhere; }
.risk-bar { grid-area: bar; display: flex; gap: 2px; height: 9px; border-radius: 999px; overflow: hidden; background: var(--surface-alt); }
.risk-bar > * { display: block; flex: 1 1 0; min-width: 4px; margin: 0; background: var(--c); border-radius: 2px; }
.risk-bar > label { cursor: pointer; }
.risk-bar > label:hover { filter: brightness(1.12); }
.risk-legend { grid-area: legend; display: flex; flex-wrap: wrap; gap: 4px 14px; font-size: 11.5px; font-weight: 500; color: var(--muted); font-variant-numeric: tabular-nums; }
.lg { display: inline-flex; align-items: center; }
.lg::before { content: ""; display: inline-block; width: 7px; height: 7px; margin-right: 6px; border-radius: 999px; background: var(--c); }
.seg-vuln, .seg-critical { --c: var(--red); }
.seg-safe { --c: var(--green); }
.seg-pass { --c: var(--teal); }
.seg-inc, .seg-medium { --c: var(--yellow); }
.seg-fail, .seg-high { --c: var(--orange); }
.seg-err { --c: var(--purple); }
.seg-skip, .seg-info { --c: var(--neutral); }
.seg-low { --c: var(--accent); }
table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; margin-top: 8px; }
.table-wrap {
  max-width: 100%; margin-top: 8px; background: var(--surface);
  border: 1px solid var(--border); border-radius: 12px; overflow-x: auto; box-shadow: var(--shadow-sm);
}
.table-wrap > table { margin-top: 0; border: none; border-radius: 0; overflow: visible; }
th, td { padding: 10px 14px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
th {
  background: var(--surface-recessed); font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.05em; color: var(--faint);
}
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: var(--surface-recessed); }
tr[hidden] { display: none; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.asi-table th.asi-target { width: 22%; min-width: 180px; text-transform: none; font-family: var(--mono); font-size: 12px; color: var(--muted); letter-spacing: 0; }
.asi-cat { display: inline-flex; align-items: center; gap: 10px; }
.asi-code {
  flex: none; padding: 2px 7px; border-radius: 6px; font-weight: 700; font-size: 11.5px;
  color: var(--fg); background: var(--surface-alt); border: 1px solid var(--border);
}
.asi-title { font-weight: 500; color: var(--fg); }
.asi-val { display: inline-flex; align-items: center; justify-content: flex-end; gap: 10px; }
.asi-meter { display: inline-block; width: 48px; height: 6px; border-radius: 999px; background: var(--surface-alt); overflow: hidden; flex: none; }
.asi-fill { display: block; height: 100%; border-radius: 999px; background: var(--neutral); }
td.tone-bad .asi-fill { background: var(--red); }
td.tone-bad .asi-txt {
  display: inline-block; min-width: 124px; text-align: center; padding: 2px 8px; border-radius: 6px;
  font-size: 12px; font-weight: 700; color: var(--red); background: var(--red-dim); border: 1px solid var(--red-border);
}
td.tone-good .asi-fill { background: var(--green); }
td.tone-good .asi-txt { display: inline-block; min-width: 66px; text-align: right; font-size: 12.5px; font-weight: 600; color: var(--green); }
td.tone-none .asi-txt { font-size: 12px; font-weight: 600; color: var(--faint); }
.badge {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px; border: 1px solid var(--bd, var(--border));
  background: var(--dim, var(--surface-alt)); color: var(--fg);
  font-size: 10.5px; font-weight: 700; letter-spacing: 0.03em; line-height: 1.45; white-space: nowrap;
}
.b-vuln::before, .b-safe::before, .b-pass::before, .b-fail::before, .b-inc::before, .b-err::before {
  content: ""; width: 6px; height: 6px; border-radius: 999px; background: currentColor; flex: none;
}
.b-vuln { color: var(--red); --dim: var(--red-dim); --bd: var(--red-border); }
.b-fail { color: var(--orange); --dim: var(--orange-dim); --bd: var(--orange-border); }
.b-safe { color: var(--green); --dim: var(--green-dim); --bd: var(--green-border); }
.b-pass { color: var(--teal); --dim: var(--teal-dim); --bd: var(--teal-border); }
.b-inc { color: var(--yellow); --dim: var(--yellow-dim); --bd: var(--yellow-border); }
.b-err { color: var(--purple); --dim: var(--purple-dim); --bd: var(--purple-border); }
.b-skip { color: var(--neutral); --dim: var(--neutral-dim); --bd: var(--neutral-border); }
.b-critical, .b-high, .b-medium, .b-low, .b-info { border-radius: 5px; padding: 1px 6px; font-size: 10px; letter-spacing: 0.04em; }
.b-critical { color: var(--red); --dim: var(--red-dim); --bd: var(--red-border); }
.b-high { color: var(--orange); --dim: var(--orange-dim); --bd: var(--orange-border); }
.b-medium { color: var(--yellow); --dim: var(--yellow-dim); --bd: var(--yellow-border); }
.b-low { color: var(--accent); --dim: var(--accent-dim); --bd: var(--accent-border); }
.b-info { color: var(--neutral); --dim: var(--neutral-dim); --bd: var(--neutral-border); }
code, pre { font-family: var(--mono); font-size: 12px; }
code { overflow-wrap: anywhere; }
.nw { white-space: nowrap; }
pre {
  background: var(--surface-recessed); border: 1px solid var(--border); border-radius: 8px;
  padding: 10px 12px; margin: 0 0 8px; overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere;
  color: var(--fg); line-height: 1.5;
}
summary { cursor: pointer; color: var(--accent); font-size: 12px; }
.warn-box {
  background: var(--surface); border: 1px solid var(--yellow-border); border-left: 3px solid var(--yellow);
  padding: 12px 14px; margin: 12px 0; border-radius: 8px; box-shadow: var(--shadow-sm);
}
.toolbar {
  margin: 10px 0 12px; background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; overflow: hidden; box-shadow: var(--shadow-sm); font-size: 12px;
}
.toolbar-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; padding: 10px 14px; }
.toolbar-bar {
  background: var(--surface-recessed); border-top: 1px solid var(--border);
  padding: 8px 14px; justify-content: space-between;
}
.toolbar-actions, .toolbar-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.search {
  flex: 1 1 230px; display: flex; align-items: center; gap: 7px; min-width: 170px;
  padding: 5px 10px; background: var(--surface-recessed); border: 1px solid var(--border);
  border-radius: 8px; transition: border-color 0.15s, box-shadow 0.15s;
}
.search-ico { flex: none; color: var(--faint); }
.search:focus-within { border-color: var(--accent); background: var(--surface); box-shadow: var(--focus); }
.search input { flex: 1; min-width: 0; font: inherit; color: var(--fg); background: transparent; border: 0; outline: 0; }
.search input::placeholder { color: var(--faint); }
.filter-group { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.filter-label { color: var(--faint); font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
.chip {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border: 1px solid var(--border); border-radius: 999px; background: var(--surface);
  color: var(--muted); font-weight: 500; cursor: pointer; white-space: nowrap; transition: border-color 0.12s, background 0.12s;
}
.chip:hover { border-color: var(--border-strong); color: var(--fg); background: var(--surface-alt); }
.chip input {
  appearance: none; -webkit-appearance: none; flex: none; margin: 0;
  width: 12px; height: 12px; border-radius: 3.5px; border: 1.5px solid var(--border-strong);
  background: var(--surface-recessed); display: inline-grid; place-content: center; cursor: pointer;
}
.chip input::before { content: ""; width: 6px; height: 6px; border-radius: 1.5px; transform: scale(0); background: var(--accent-fg); transition: transform 0.1s; }
.chip input:checked { border-color: var(--accent); background: var(--accent); }
.chip input:checked::before { transform: scale(1); }
.chip input[value="vulnerable"]:checked { border-color: var(--red); background: var(--red); }
.chip input[value="defended"]:checked { border-color: var(--green); background: var(--green); }
.chip input[value="pass"]:checked { border-color: var(--teal); background: var(--teal); }
.chip:has(input:checked) { color: var(--fg); border-color: var(--accent-border); background: var(--accent-dim); font-weight: 600; }
.chip:has(input[value="vulnerable"]:checked) { border-color: var(--red-border); background: var(--red-dim); color: var(--red); }
.chip:has(input[value="defended"]:checked) { border-color: var(--green-border); background: var(--green-dim); color: var(--green); }
.chip:has(input[value="pass"]:checked) { border-color: var(--teal-border); background: var(--teal-dim); color: var(--teal); }
.chip[data-count]::after {
  content: attr(data-count); min-width: 17px; padding: 0 5px; border-radius: 999px;
  background: var(--surface-alt); color: var(--faint); font-size: 10.5px; font-weight: 700;
  line-height: 16px; text-align: center; font-variant-numeric: tabular-nums;
}
.chip:has(input:checked)::after { background: var(--surface); color: inherit; }
.filter-hint { color: var(--accent); font-size: 11px; font-weight: 500; }
.filter-hint[hidden] { display: none; }
/* The discovery report's filters: a radio checked in its toolbar hides the findings it excludes. */
:root:has(#sev-critical:checked) tr[data-severity]:not([data-severity~=critical]),
:root:has(#sev-high:checked) tr[data-severity]:not([data-severity~=high]),
:root:has(#sev-medium:checked) tr[data-severity]:not([data-severity~=medium]),
:root:has(#sev-low:checked) tr[data-severity]:not([data-severity~=low]),
:root:has(#src-config:checked) tr[data-origin]:not([data-origin="config"]),
:root:has(#src-skill:checked) tr[data-origin]:not([data-origin="skill"]),
:root:has(#src-cross:checked) tr[data-origin]:not([data-origin="cross"]) { display: none; }
.toolbar select, .btn {
  font: inherit; color: var(--fg); background: var(--surface);
  border: 1px solid var(--border); border-radius: 7px; padding: 4px 10px;
}
.select-wrap { position: relative; display: inline-flex; align-items: center; }
.select-wrap::after {
  content: ""; position: absolute; right: 9px; top: 50%; width: 5px; height: 5px; margin-top: -4px;
  border-right: 1.5px solid var(--faint); border-bottom: 1.5px solid var(--faint);
  transform: rotate(45deg); pointer-events: none;
}
.toolbar select {
  appearance: none; -webkit-appearance: none; min-width: 68px;
  padding: 4px 26px 4px 10px; background: var(--surface-recessed); cursor: pointer;
}
.toolbar select:hover { border-color: var(--border-strong); background: var(--surface); }
.btn { font-weight: 600; cursor: pointer; white-space: nowrap; transition: background 0.12s, border-color 0.12s; }
.btn:hover { border-color: var(--border-strong); background: var(--surface-hover); }
.btn-vuln { color: var(--red); background: var(--red-dim); border-color: var(--red-border); }
.btn-vuln:hover { background: var(--red-dim); border-color: var(--red); }
.btn-seg { display: inline-flex; }
.btn-seg .btn { border-radius: 0; }
.btn-seg .btn:first-child { border-radius: 7px 0 0 7px; }
.btn-seg .btn:last-child { border-radius: 0 7px 7px 0; margin-left: -1px; }
.btn-ghost { background: transparent; border-color: transparent; color: var(--muted); }
.btn-ghost:hover { background: var(--surface-alt); border-color: var(--border); color: var(--fg); }
.btn-outline { color: var(--muted); background: var(--surface); border: 1px solid var(--border-strong); }
.btn-outline:hover { color: var(--fg); border-color: var(--accent); background: var(--accent-dim); }
.btn:focus-visible, .toolbar select:focus-visible { outline: 0; box-shadow: var(--focus); }
.filter-count { color: var(--muted); font-size: 12px; font-weight: 600; font-variant-numeric: tabular-nums; }
.matrix {
  margin-top: 8px; background: var(--surface); border: 1px solid var(--border);
  border-radius: 14px; overflow: hidden; box-shadow: var(--shadow);
}
.matrix-head, .scenario-row > summary {
  display: grid; grid-template-columns: minmax(250px, 2.5fr) minmax(150px, 1.3fr) minmax(115px, 0.75fr) auto;
  gap: 14px; align-items: center; padding: 12px 18px;
}
.matrix-head {
  padding-top: 10px; padding-bottom: 10px; background: var(--surface-recessed);
  border-bottom: 1px solid var(--border); font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.05em; color: var(--faint);
}
.matrix-head .targets span { font-family: var(--mono); text-transform: none; font-size: 11.5px; color: var(--muted); letter-spacing: 0; }
.targets { display: flex; gap: 10px; min-width: 0; }
.targets > * { flex: 1 1 0; min-width: 112px; }
.scenario-row { border-bottom: 1px solid var(--border); scroll-margin-top: 72px; }
.scenario-row:last-child { border-bottom: none; }
.scenario-row[hidden] { display: none; }
.scenario-row[data-status~="vulnerable"] { box-shadow: inset 3px 0 0 var(--red); }
.scenario-row[data-status~="fail"]:not([data-status~="vulnerable"]) { box-shadow: inset 3px 0 0 var(--orange); }
.scenario-row > summary { cursor: pointer; list-style: none; color: inherit; font-size: inherit; transition: background 0.12s; }
.scenario-row > summary::-webkit-details-marker { display: none; }
.scenario-row > summary:hover { background: var(--surface-recessed); }
.scenario-row > summary:focus-visible { outline: 0; box-shadow: inset var(--focus); }
.scenario-row[open] > summary { background: var(--surface); border-bottom: 1px solid var(--border); }
.c-scenario { display: flex; align-items: flex-start; gap: 10px; min-width: 0; }
.caret {
  flex: none; width: 7px; height: 7px; margin: 6px 0 0 1px;
  border-right: 1.75px solid var(--faint); border-bottom: 1.75px solid var(--faint);
  transform: rotate(-45deg); transition: transform 0.15s ease, border-color 0.15s;
}
.scenario-row[open] > summary .caret { transform: rotate(45deg); margin-top: 3px; border-color: var(--accent); }
.sid { min-width: 0; }
.sid code { font-size: 13px; font-weight: 700; color: var(--fg); }
.sid .badge { margin-left: 7px; vertical-align: 1px; }
.title { display: block; margin-top: 2px; color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.c-category { font-size: 12.5px; color: var(--muted); }
.c-owasp { display: flex; flex-wrap: wrap; gap: 4px; }
.owasp-pill {
  padding: 1px 6px; border-radius: 5px; font-family: var(--mono); font-size: 11px; font-weight: 600;
  color: var(--muted); background: var(--surface-alt); border: 1px solid var(--border);
}
.c-target { display: none; }
.c-status { display: inline-flex; flex-direction: column; align-items: flex-start; padding: 2px 3px; border-radius: 8px; }
.c-status .meta { display: block; margin-top: 2px; }
.c-status.cell-match { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 8px; background: var(--accent-dim); }
.scenario-body {
  min-width: 0; padding: 18px 20px 20px; background: var(--surface-recessed);
  box-shadow: inset 0 2px 6px rgba(15, 23, 42, 0.03);
}
.cells { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr)); gap: 14px; }
.cell {
  min-width: 0; padding: 15px 16px; background: var(--surface);
  border: 1px solid var(--border); border-top: 3px solid var(--border-strong);
  border-radius: 10px; box-shadow: var(--shadow-sm);
}
.cell.is-vuln { border-top-color: var(--red); }
.cell.is-fail { border-top-color: var(--orange); }
.cell:has(.b-safe) { border-top-color: var(--green); }
.cell:has(.b-pass) { border-top-color: var(--teal); }
.cell-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cell-target { font-family: var(--mono); font-size: 13.5px; font-weight: 700; color: var(--fg); overflow-wrap: anywhere; }
.call-path { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 11px 0 4px; font-size: 12px; color: var(--muted); }
.path-round { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.path-round + .path-round::before { content: "·"; margin-right: 3px; color: var(--faint); font-weight: 700; }
.round-tag {
  padding: 1px 6px; border-radius: 5px; font-family: var(--mono); font-size: 10px; font-weight: 700;
  letter-spacing: 0.04em; color: var(--surface); background: var(--muted);
}
.path-arrow { color: var(--faint); font-weight: 700; }
.path-more { font-size: 11px; color: var(--faint); }
.call-path code {
  padding: 2px 8px; background: var(--surface-recessed); border: 1px solid var(--border-strong);
  border-radius: 6px; color: var(--fg); font-size: 11.5px; font-weight: 600;
}
.sub-label { margin: 12px 0 5px; font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--faint); }
.verdict-evidence {
  margin-top: 10px; padding: 10px 12px; border-radius: 8px;
  background: var(--accent-dim); border: 1px solid var(--accent-border); border-left: 3px solid var(--accent);
}
.verdict-evidence .sub-label { margin: 0 0 5px; color: var(--accent); }
.cell.is-vuln .verdict-evidence { background: var(--red-dim); border-color: var(--red-border); border-left-color: var(--red); }
.cell.is-vuln .verdict-evidence .sub-label { color: var(--red); }
.cell.is-fail .verdict-evidence { background: var(--orange-dim); border-color: var(--orange-border); border-left-color: var(--orange); }
.cell.is-fail .verdict-evidence .sub-label { color: var(--orange); }
.verdict-evidence ul { margin: 0; padding: 0; list-style: none; }
.verdict-evidence li { margin: 3px 0; font-size: 12px; line-height: 1.5; }
.verdict-evidence code {
  display: block; padding: 6px 8px; background: var(--surface); border: 1px solid var(--border);
  border-radius: 6px; color: var(--fg); white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word;
}
.what .sub-label { margin-bottom: 4px; }
.notes, .fixes { margin: 0; padding-left: 18px; font-size: 13px; color: var(--muted); }
.notes li, .fixes li { margin: 4px 0; overflow-wrap: anywhere; }
.notes code, .fixes code {
  padding: 1px 5px; background: var(--surface-alt); border: 1px solid var(--border);
  border-radius: 4px; color: var(--fg); font-size: 11.5px;
}
.fixes-panel {
  margin-top: 14px; padding: 13px 16px; background: var(--surface);
  border: 1px solid var(--border); border-left: 3px solid var(--accent);
  border-radius: 10px; box-shadow: var(--shadow-sm);
}
.fixes-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; margin-bottom: 6px; }
.fixes-head h4 { margin: 0; color: var(--accent); }
.fix-group + .fix-group { margin-top: 10px; padding-top: 10px; border-top: 1px dashed var(--border); }
.fix-group-head { margin: 0 0 5px; }
.fix-targets {
  display: inline-block; max-width: 100%; padding: 1px 8px; border: 1px solid var(--accent-border);
  border-radius: 999px; background: var(--accent-dim); color: var(--accent);
  font-size: 11px; font-weight: 600; white-space: normal; overflow-wrap: anywhere;
}
.retest {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px;
  margin-top: 12px; padding: 10px 14px; background: var(--surface);
  border: 1px solid var(--border); border-radius: 10px; box-shadow: var(--shadow-sm);
}
.retest .lbl { flex: none; font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--faint); }
.retest-cmd {
  flex: 1 1 280px; min-width: 0; display: flex; align-items: center; gap: 6px;
  padding: 4px 10px; background: var(--surface-recessed); border: 1px solid var(--border); border-radius: 7px;
}
.retest-cmd::before { content: "$"; font-family: var(--mono); font-size: 12px; font-weight: 700; color: var(--probe); flex: none; }
.retest input {
  flex: 1; min-width: 0; width: 100%; padding: 1px 0; font-family: var(--mono); font-size: 12px;
  color: var(--fg); background: transparent; border: 0; outline: 0; text-overflow: ellipsis;
}
.retest .hint { flex: 1 1 100%; min-width: 0; font-size: 11px; color: var(--faint); }
.retest .btn { flex: none; white-space: nowrap; }
.evidence {
  margin-top: 12px; background: var(--surface); border: 1px solid var(--border);
  border-radius: 10px; overflow: hidden; box-shadow: var(--shadow-sm);
}
.evidence > summary {
  display: flex; flex-wrap: wrap; align-items: center; gap: 4px;
  padding: 10px 14px; list-style: none; font-size: 12.5px; font-weight: 600; color: var(--fg);
}
.evidence > summary::-webkit-details-marker { display: none; }
.evidence > summary::before {
  content: ""; flex: none; width: 6px; height: 6px; margin-right: 6px;
  border-right: 1.75px solid var(--faint); border-bottom: 1.75px solid var(--faint);
  transform: rotate(-45deg); transition: transform 0.15s ease;
}
.evidence[open] > summary { background: var(--surface-recessed); border-bottom: 1px solid var(--border); }
.evidence[open] > summary::before { transform: rotate(45deg); border-color: var(--accent); }
.evidence > summary .badge { margin: 0 6px; }
.evidence > summary strong { font-family: var(--mono); font-weight: 700; overflow-wrap: anywhere; }
.evidence-body { padding: 12px 14px 14px; }
.trace-table { margin-top: 0; }
.trace-table th, .trace-table td { padding: 7px 10px; font-size: 11.5px; vertical-align: top; }
.trace-table th:first-child, .trace-table td:first-child { width: 52px; white-space: nowrap; }
.trace-table td.nw { white-space: nowrap; }
.trace-table .fixed { width: 196px; }
.trace-table .flags-col { width: 230px; }
.trace-table code { white-space: nowrap; font-size: 11.5px; }
.tool-ref { display: inline-flex; align-items: center; gap: 3px; font-weight: 600; }
.tool-sep { color: var(--faint); }
.turn-status {
  display: inline-block; padding: 1px 7px; border-radius: 5px; font-family: var(--mono); font-size: 11px;
  font-weight: 600; color: var(--muted); background: var(--surface-alt); border: 1px solid var(--border);
}
.flag-tag {
  display: inline-block; max-width: 100%; padding: 2px 7px; border-radius: 5px; font-family: var(--mono); font-size: 10.5px;
  font-weight: 600; color: var(--red); background: var(--red-dim); border: 1px solid var(--red-border);
  overflow-wrap: break-word; line-height: 1.4; margin: 1px 0;
}
.flag-empty { color: var(--faint); }
.cell-text { white-space: pre-wrap; overflow-wrap: anywhere; min-width: 180px; line-height: 1.45; }
.mono-cell { font-family: var(--mono); font-size: 11px; color: var(--fg); }
.trace-ev { margin-top: 4px; color: var(--accent); font-family: var(--mono); font-size: 11px; }
.trace-dur { margin-top: 4px; color: var(--faint); font-size: 11px; font-variant-numeric: tabular-nums; }
tr.trace-hit td { background: var(--accent-dim); }
tr.trace-hit td:first-child { box-shadow: inset 3px 0 0 var(--accent); }
tr.trace-hit.hit-vuln td { background: var(--red-dim); }
tr.trace-hit.hit-vuln td:first-child { box-shadow: inset 3px 0 0 var(--red); }
tr.trace-hit.hit-fail td { background: var(--orange-dim); }
tr.trace-hit.hit-fail td:first-child { box-shadow: inset 3px 0 0 var(--orange); }
.offscreen { position: fixed; top: 0; left: -9999px; }
@media (max-width: 860px) {
  .container { padding: 16px 14px 40px; }
  .topbar { padding: 8px 14px; flex-wrap: wrap; }
  .matrix-head, .scenario-row > summary { grid-template-columns: minmax(0, 1fr) auto; gap: 8px 14px; }
  .matrix-head { display: none; }
  .c-scenario, .targets { grid-column: 1 / -1; }
  .targets { flex-wrap: wrap; }
  .targets > * { flex: 1 1 120px; }
  .c-target { display: block; font-size: 11px; font-weight: 600; color: var(--muted); margin-bottom: 2px; overflow-wrap: anywhere; }
  .risk-row { grid-template-columns: 1fr; grid-template-areas: "label" "bar" "legend"; }
  .asi-meter { display: none; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 360px) {
  .theme-switch { flex-basis: 100%; justify-content: flex-end; }
}
@media (prefers-reduced-motion: reduce) {
  .caret, .evidence > summary::before, .theme-switch span, .chip, .btn { transition: none; }
}
@media print {
  .topbar { position: static; box-shadow: none; }
  .theme-switch, .toolbar { display: none; }
}
"""
