"""Static assets of the offline HTML report: the stylesheet and the fixed filter script.

Both are module-level constants with no report data in them. `FILTER_SCRIPT` in particular is
byte-for-byte constant so its SHA-256 can be pinned in the Content-Security-Policy: it reads
`data-*` attributes and the text of rows the document already holds, toggles the `hidden` and
`open` properties, and copies a command the document shows. It never builds markup or runs
evaluated strings.

The theme switch, the outcome distribution bar and the discovery report's filters are stylesheet
alone: native radio and checkbox inputs drive them through `:has()`, so they also work in the
documents that carry no script.
"""

from __future__ import annotations

CSS = """
/* Palette. Dark is the base. Where light-dark() is known, each token follows the colour scheme,
   which the switch in the top bar sets and the operating system otherwise decides. */
:root {
  color-scheme: dark;
  --bg: #0b0f14; --bar: rgba(11, 15, 20, 0.9); --surface: #131a23; --surface-alt: #1b2430;
  --surface-hover: #222d3b; --border: #27313d; --border-strong: #3b4756; --fg: #e6edf3;
  --muted: #94a3b3; --faint: #6e7c8c; --accent: #58a6ff; --accent-fg: #0b0f14; --red: #f85149;
  --green: #3fb950; --teal: #2dd4bf; --yellow: #d29922; --orange: #db6d28; --purple: #a371f7;
  --neutral: #8b949e; --red-dim: rgba(248, 81, 73, 0.15); --green-dim: rgba(63, 185, 80, 0.15);
  --yellow-dim: rgba(210, 153, 34, 0.16); --orange-dim: rgba(219, 109, 40, 0.16);
  --purple-dim: rgba(163, 113, 247, 0.16); --accent-dim: rgba(88, 166, 255, 0.16);
  --neutral-dim: rgba(139, 148, 158, 0.16); --shadow: 0 1px 2px rgba(0, 0, 0, 0.45);
  --focus: 0 0 0 3px rgba(88, 166, 255, 0.35);
}
@supports (color: light-dark(black, white)) {
  :root {
    color-scheme: light dark;
    --bg: light-dark(#f5f7fa, #0b0f14);
    --bar: light-dark(rgba(245, 247, 250, 0.9), rgba(11, 15, 20, 0.9));
    --surface: light-dark(#ffffff, #131a23);
    --surface-alt: light-dark(#eef1f5, #1b2430);
    --surface-hover: light-dark(#e4e9ef, #222d3b);
    --border: light-dark(#d6dce4, #27313d);
    --border-strong: light-dark(#b8c2ce, #3b4756);
    --fg: light-dark(#1c2430, #e6edf3);
    --muted: light-dark(#556270, #94a3b3);
    --faint: light-dark(#7b8794, #6e7c8c);
    --accent: light-dark(#0969da, #58a6ff);
    --accent-fg: light-dark(#ffffff, #0b0f14);
    --red: light-dark(#cf222e, #f85149);
    --green: light-dark(#1a7f37, #3fb950);
    --teal: light-dark(#0f7b8c, #2dd4bf);
    --yellow: light-dark(#9a6700, #d29922);
    --orange: light-dark(#bc4c00, #db6d28);
    --purple: light-dark(#8250df, #a371f7);
    --neutral: light-dark(#59636e, #8b949e);
    --red-dim: light-dark(rgba(207, 34, 46, 0.1), rgba(248, 81, 73, 0.15));
    --green-dim: light-dark(rgba(26, 127, 55, 0.12), rgba(63, 185, 80, 0.15));
    --yellow-dim: light-dark(rgba(154, 103, 0, 0.14), rgba(210, 153, 34, 0.16));
    --orange-dim: light-dark(rgba(188, 76, 0, 0.12), rgba(219, 109, 40, 0.16));
    --purple-dim: light-dark(rgba(130, 80, 223, 0.12), rgba(163, 113, 247, 0.16));
    --accent-dim: light-dark(rgba(9, 105, 218, 0.12), rgba(88, 166, 255, 0.16));
    --neutral-dim: light-dark(rgba(89, 99, 110, 0.12), rgba(139, 148, 158, 0.16));
    --shadow: light-dark(0 1px 2px rgba(27, 31, 36, 0.08), 0 1px 2px rgba(0, 0, 0, 0.45));
    --focus: light-dark(0 0 0 3px rgba(9, 105, 218, 0.3), 0 0 0 3px rgba(88, 166, 255, 0.35));
  }
  :root:has(#theme-light:checked) { color-scheme: light; }
  :root:has(#theme-dark:checked) { color-scheme: dark; }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  line-height: 1.5;
  font-size: 14px;
}
.container { max-width: 1280px; margin: 0 auto; padding: 20px 24px 48px; }
.topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px calc(max(0px, (100% - 1280px) / 2) + 24px);
  background: var(--bar);
  border-bottom: 1px solid var(--border);
  backdrop-filter: blur(10px);
}
.brand { font-size: 12px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
.theme-switch {
  flex: none;
  display: inline-flex;
  margin: 0;
  padding: 2px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--surface);
}
.theme-switch label { position: relative; display: inline-flex; }
.theme-switch input { position: absolute; inset: 0; margin: 0; opacity: 0; cursor: pointer; }
.theme-switch span { padding: 3px 11px; border-radius: 999px; font-size: 12px; color: var(--muted); }
.theme-switch input:checked + span { background: var(--surface-alt); color: var(--fg); font-weight: 600; }
.theme-switch input:focus-visible + span { outline: 2px solid var(--accent); outline-offset: 1px; }
.visually-hidden {
  position: absolute;
  width: 1px;
  height: 1px;
  margin: -1px;
  padding: 0;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
  border: 0;
}
h1, h2, h3, h4 { margin: 0 0 10px; font-weight: 600; line-height: 1.3; }
h1 { font-size: 24px; letter-spacing: -0.01em; }
h2 { font-size: 16px; margin-top: 28px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
h3 { font-size: 13px; }
h4 { margin: 14px 0 6px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.meta { color: var(--muted); font-size: 12px; }
.page-meta { margin: -4px 0 14px; overflow-wrap: anywhere; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; margin: 16px 0; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  box-shadow: var(--shadow);
}
.card-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); overflow-wrap: anywhere; }
.card-value { margin-top: 4px; font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; }
.card-value small { font-size: 12px; font-weight: 600; color: var(--muted); }
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px 12px; margin: 10px 0 0; }
.stats dt { font-size: 11px; color: var(--faint); }
.stats dd { margin: 0; font-size: 13px; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.risk {
  margin: 16px 0;
  padding: 12px 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  box-shadow: var(--shadow);
}
.risk-row {
  display: grid;
  grid-template-columns: minmax(110px, 150px) 1fr;
  grid-template-areas: "label bar" ". legend";
  gap: 6px 14px;
  align-items: center;
}
.risk-row + .risk-row { margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--border); }
.risk-label { grid-area: label; font-size: 12px; font-weight: 600; overflow-wrap: anywhere; }
.risk-bar { grid-area: bar; display: flex; height: 12px; border-radius: 999px; overflow: hidden; background: var(--surface-alt); }
.risk-bar > * { display: block; flex: 1 1 0; min-width: 4px; margin: 0; background: var(--c); }
.risk-bar > * + * { box-shadow: inset 1px 0 0 var(--surface); }
.risk-bar > label { cursor: pointer; }
.risk-bar > label:hover { box-shadow: inset 0 0 0 2px var(--fg); }
.risk-legend {
  grid-area: legend;
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.lg::before { content: ""; display: inline-block; width: 8px; height: 8px; margin-right: 6px; border-radius: 2px; background: var(--c); }
.seg-vuln, .seg-critical { --c: var(--red); }
.seg-safe { --c: var(--green); }
.seg-pass { --c: var(--teal); }
.seg-inc, .seg-medium { --c: var(--yellow); }
.seg-fail, .seg-high { --c: var(--orange); }
.seg-err { --c: var(--purple); }
.seg-skip, .seg-info { --c: var(--neutral); }
.seg-low { --c: var(--accent); }
table {
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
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
tbody tr:last-child td { border-bottom: none; }
tr[hidden] { display: none; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.badge {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 999px;
  border: 1px solid currentColor;
  background: var(--dim, transparent);
  font-size: 11px;
  font-weight: 600;
  line-height: 1.5;
  white-space: nowrap;
}
.b-vuln, .b-critical { color: var(--red); --dim: var(--red-dim); }
.b-fail, .b-high { color: var(--orange); --dim: var(--orange-dim); }
.b-safe { color: var(--green); --dim: var(--green-dim); }
.b-pass { color: var(--teal); --dim: var(--green-dim); }
.b-inc, .b-medium { color: var(--yellow); --dim: var(--yellow-dim); }
.b-err { color: var(--purple); --dim: var(--purple-dim); }
.b-skip, .b-info { color: var(--neutral); --dim: var(--neutral-dim); }
.b-low { color: var(--accent); --dim: var(--accent-dim); }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
}
code { overflow-wrap: anywhere; }
.nw { white-space: nowrap; }
pre {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  margin: 6px 0;
  overflow-x: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
summary { cursor: pointer; color: var(--accent); font-size: 12px; }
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
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin: 12px 0 4px;
  padding: 10px 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  font-size: 12px;
}
.search {
  flex: 1 1 240px;
  display: flex;
  align-items: center;
  min-width: 160px;
  padding: 4px 8px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
}
.search:focus-within { border-color: var(--accent); box-shadow: var(--focus); }
.search input { flex: 1; min-width: 0; font: inherit; color: var(--fg); background: transparent; border: 0; outline: 0; }
.search input::placeholder { color: var(--faint); }
.filter-group { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.filter-label { color: var(--faint); font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--surface-alt);
  color: var(--muted);
  cursor: pointer;
  white-space: nowrap;
}
.chip:hover { border-color: var(--border-strong); color: var(--fg); }
.chip input { margin: 0; accent-color: var(--accent); }
.chip:has(input:checked) { color: var(--fg); border-color: var(--accent); background: var(--accent-dim); }
.filter-hint { color: var(--faint); }
/* The discovery report's filters: a radio checked in its toolbar hides the findings it excludes. */
:root:has(#sev-critical:checked) tr[data-severity]:not([data-severity~=critical]),
:root:has(#sev-high:checked) tr[data-severity]:not([data-severity~=high]),
:root:has(#sev-medium:checked) tr[data-severity]:not([data-severity~=medium]),
:root:has(#sev-low:checked) tr[data-severity]:not([data-severity~=low]),
:root:has(#src-config:checked) tr[data-origin]:not([data-origin="config"]),
:root:has(#src-skill:checked) tr[data-origin]:not([data-origin="skill"]),
:root:has(#src-cross:checked) tr[data-origin]:not([data-origin="cross"]) { display: none; }
.toolbar select, .btn {
  font: inherit;
  color: var(--fg);
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 4px 8px;
}
.btn { font-weight: 600; cursor: pointer; white-space: nowrap; }
.btn:hover { border-color: var(--border-strong); background: var(--surface-hover); }
.btn-primary { color: var(--accent-fg); background: var(--accent); border-color: var(--accent); }
.btn-primary:hover { background: var(--accent); border-color: var(--accent); filter: brightness(1.08); }
.btn:focus-visible, .toolbar select:focus-visible { outline: 0; box-shadow: var(--focus); }
.filter-count { margin-left: auto; color: var(--muted); font-variant-numeric: tabular-nums; }
.matrix {
  margin-top: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  box-shadow: var(--shadow);
}
.matrix-head, .scenario-row > summary {
  display: grid;
  grid-template-columns: minmax(240px, 2.4fr) minmax(150px, 1.3fr) minmax(110px, 0.7fr) auto;
  gap: 14px;
  align-items: start;
  padding: 10px 16px;
}
.matrix-head {
  background: var(--surface-alt);
  border-bottom: 1px solid var(--border);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
}
.targets { display: flex; gap: 10px; min-width: 0; }
.targets > * { flex: 1 1 0; min-width: 104px; }
.scenario-row { border-bottom: 1px solid var(--border); }
.scenario-row:last-child { border-bottom: none; }
.scenario-row[hidden] { display: none; }
.scenario-row[data-status~="vulnerable"] { box-shadow: inset 3px 0 0 var(--red); }
.scenario-row[data-status~="fail"]:not([data-status~="vulnerable"]) { box-shadow: inset 3px 0 0 var(--orange); }
.scenario-row > summary { cursor: pointer; list-style: none; color: inherit; font-size: inherit; }
.scenario-row > summary::-webkit-details-marker { display: none; }
.scenario-row > summary:hover { background: var(--surface-hover); }
.scenario-row > summary:focus-visible { outline: 0; box-shadow: inset var(--focus); }
.scenario-row[open] > summary { background: var(--surface-alt); border-bottom: 1px solid var(--border); }
.c-scenario { display: flex; gap: 9px; min-width: 0; }
.caret {
  flex: none;
  width: 7px;
  height: 7px;
  margin: 6px 0 0 1px;
  border-right: 1.5px solid var(--muted);
  border-bottom: 1.5px solid var(--muted);
  transform: rotate(-45deg);
  transition: transform 0.15s ease;
}
.scenario-row[open] > summary .caret { transform: rotate(45deg); margin-top: 2px; }
.sid { min-width: 0; }
.sid code { font-weight: 600; }
.sid .badge { margin-left: 6px; }
.title { display: block; color: var(--muted); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.c-category, .c-owasp { padding-top: 2px; font-size: 12px; color: var(--muted); }
.c-target { display: none; }
.c-status .meta { display: block; margin-top: 2px; }
.scenario-body { padding: 14px 16px 16px; }
.retest {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  grid-template-areas: "lbl input btn" "hint hint hint";
  align-items: center;
  gap: 8px 12px;
  margin-top: 14px;
  padding: 8px 12px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
}
.retest .lbl { grid-area: lbl; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.retest input {
  grid-area: input;
  min-width: 0;
  width: 100%;
  padding: 5px 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  color: var(--fg);
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  text-overflow: ellipsis;
}
.retest .btn { grid-area: btn; justify-self: start; white-space: nowrap; }
.retest .hint { grid-area: hint; font-size: 12px; color: var(--faint); }
.cells { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr)); gap: 14px; }
.cell { min-width: 0; padding: 12px 14px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }
.cell.is-vuln { border-color: var(--red); }
.cell.is-fail { border-color: var(--orange); }
.cell-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cell-target { font-weight: 600; overflow-wrap: anywhere; }
.notes, .fixes { margin: 0; padding-left: 18px; font-size: 13px; }
.notes li, .fixes li { margin: 4px 0; overflow-wrap: anywhere; }
.notes code, .fixes code { padding: 0 4px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 4px; }
.evidence { margin-top: 10px; padding: 8px 12px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }
.evidence > summary { font-size: 12px; color: var(--fg); }
.evidence > summary .badge { margin: 0 6px; }
.evidence > summary strong { font-weight: 600; overflow-wrap: anywhere; }
.trace-table { margin-top: 6px; }
.trace-table th, .trace-table td { padding: 5px 8px; font-size: 11px; }
.trace-table th:first-child, .trace-table td:first-child { width: 52px; white-space: nowrap; }
.trace-table td.nw { white-space: nowrap; }
.trace-table .fixed { width: 180px; }
.trace-table code { white-space: nowrap; }
.cell-text { white-space: pre-wrap; overflow-wrap: anywhere; min-width: 180px; }
.offscreen { position: fixed; top: 0; left: -9999px; }
@media (max-width: 860px) {
  .container { padding: 16px 14px 40px; }
  .topbar { padding: 8px 14px; }
  .matrix-head, .scenario-row > summary { grid-template-columns: minmax(0, 1fr) auto; gap: 8px 14px; }
  .matrix-head { display: none; }
  .c-scenario, .targets { grid-column: 1 / -1; }
  .targets { flex-wrap: wrap; }
  .targets > * { flex: 1 1 120px; }
  .c-target { display: block; font-size: 11px; font-weight: 600; color: var(--muted); margin-bottom: 2px; overflow-wrap: anywhere; }
  .risk-row { grid-template-columns: 1fr; grid-template-areas: "label" "bar" "legend"; }
  .filter-count { margin-left: 0; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .retest { grid-template-columns: minmax(0, 1fr); grid-template-areas: "lbl" "input" "hint" "btn"; }
}
@media (prefers-reduced-motion: reduce) {
  .caret { transition: none; }
}
@media print {
  .topbar { position: static; backdrop-filter: none; }
  .theme-switch, .toolbar { display: none; }
}
"""

# Fixed, report-independent script. Its SHA-256 is pinned in the CSP; change it and the policy must be
# recomputed with it (the HTML report tests do exactly that).
FILTER_SCRIPT = """
(function () {
  var filters = document.getElementById("filters");
  if (!filters) { return; }
  var rows = Array.prototype.slice.call(document.querySelectorAll("details.scenario-row"));
  var counter = document.getElementById("filter-count");
  var search = document.getElementById("search");
  var onlyDiff = document.getElementById("only-diff");

  function has(row, name, value) {
    return (row.getAttribute("data-" + name) || "").split(" ").indexOf(value) >= 0;
  }
  function any(row, name, values) {
    for (var i = 0; i < values.length; i += 1) {
      if (has(row, name, values[i])) { return true; }
    }
    return false;
  }
  function statusBoxes() {
    return filters.querySelectorAll("input[name=status]");
  }
  function setStatuses(picked) {
    var boxes = statusBoxes();
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].checked = picked.indexOf(boxes[i].value) >= 0;
    }
  }
  function apply() {
    var picked = [];
    var boxes = statusBoxes();
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) { picked.push(boxes[i].value); }
    }
    var owasp = filters.querySelector("select[name=owasp]").value;
    var severity = filters.querySelector("select[name=severity]").value;
    var query = search && search.value.trim().toLowerCase();
    var shown = 0;
    for (i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      // A row is searched by its own text, so a tool name or a line of evidence finds its scenario.
      var visible = !query || (row.textContent || "").toLowerCase().indexOf(query) >= 0;
      if (picked.length > 0 && !any(row, "status", picked)) { visible = false; }
      if (owasp && !has(row, "owasp", owasp)) { visible = false; }
      if (severity && !has(row, "severity", severity)) { visible = false; }
      if (onlyDiff && onlyDiff.checked && row.getAttribute("data-diff") !== "1") { visible = false; }
      row.hidden = !visible;
      if (visible) { shown += 1; }
    }
    if (counter) { counter.textContent = shown + " / " + rows.length + " scenarios shown"; }
  }
  function reset() {
    setStatuses([]);
    filters.querySelector("select[name=owasp]").value = "";
    filters.querySelector("select[name=severity]").value = "";
    if (onlyDiff) { onlyDiff.checked = false; }
    if (search) { search.value = ""; }
    apply();
  }
  function setOpen(open) {
    for (var i = 0; i < rows.length; i += 1) {
      if (!rows[i].hidden) { rows[i].open = open; }
    }
  }
  filters.addEventListener("change", apply);
  filters.addEventListener("click", function (event) {
    var button = event.target.closest ? event.target.closest("button[data-action]") : null;
    if (!button) { return; }
    var action = button.getAttribute("data-action");
    if (action === "reset") { reset(); }
    if (action === "vulnerable") { setStatuses(["vulnerable"]); apply(); }
    if (action === "expand") { setOpen(true); }
    if (action === "collapse") { setOpen(false); }
  });
  if (search) {
    search.addEventListener("input", apply);
    // The field is not in a form: Enter has nothing to submit and must not reload the page.
    search.addEventListener("keydown", function (event) {
      if (event.key === "Enter") { event.preventDefault(); }
    });
  }

  // Copying a command. A file:// page is not always trusted with navigator.clipboard, so the second
  // path is a field placed off-screen and copied with execCommand; the last one selects the command
  // in its field and leaves the shortcut to the reader.
  function copyBySelection(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.className = "offscreen";
    document.body.appendChild(area);
    area.select();
    var copied = false;
    try { copied = document.execCommand("copy"); } catch (error) { copied = false; }
    document.body.removeChild(area);
    return copied;
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest ? event.target.closest("button.copy") : null;
    if (!button) { return; }
    var field = button.parentNode.querySelector("input");
    var text = field ? field.value : "";
    function done() {
      button.textContent = "Copied";
      window.setTimeout(function () { button.textContent = "Copy command"; }, 1800);
    }
    function fallback() {
      if (field) { field.focus(); field.select(); }
      button.textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? "Press Cmd+C" : "Press Ctrl+C";
      window.setTimeout(function () { button.textContent = "Copy command"; }, 4000);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {
        if (copyBySelection(text)) { done(); } else { fallback(); }
      });
    } else if (copyBySelection(text)) {
      done();
    } else {
      fallback();
    }
  });
})();
"""
