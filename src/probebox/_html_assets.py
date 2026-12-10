"""Static assets of the offline HTML report: the stylesheet and the fixed filter script.

Both are module-level constants with no report data in them. `FILTER_SCRIPT` in particular is
byte-for-byte constant so its SHA-256 can be pinned in the Content-Security-Policy: it only reads
`data-status` / `data-owasp` / `data-severity` attributes and toggles the `hidden` property, and it
never builds markup or runs evaluated strings.
"""

from __future__ import annotations

CSS = """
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
tr[hidden] { display: none; }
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
.b-skip, .b-low, .b-info { color: var(--muted); }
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
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  align-items: center;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  margin: 12px 0 4px;
  font-size: 12px;
}
.filter-group {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
}
.filter-label { color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.04em; }
.filter-bar label { display: inline-flex; gap: 4px; align-items: center; cursor: pointer; }
.filter-bar select, .filter-bar button {
  font: inherit;
  color: var(--fg);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 2px 6px;
}
.filter-bar button { cursor: pointer; }
.filter-count { color: var(--muted); margin-left: auto; font-variant-numeric: tabular-nums; }
noscript .meta { margin: 4px 0 8px; }
.evidence { margin-top: 10px; }
.evidence h3 { font-size: 13px; margin: 12px 0 4px; color: var(--muted); }
.trace-table { margin-top: 4px; }
.trace-table th, .trace-table td { padding: 4px 6px; font-size: 11px; }
.cell-text { white-space: pre-wrap; word-break: break-word; max-width: 480px; }
"""

# Fixed, report-independent filter script. Its SHA-256 is pinned in the CSP; change it and the
# policy must be recomputed with it (the HTML report tests do exactly that).
FILTER_SCRIPT = """
(function () {
  var form = document.getElementById("filters");
  if (!form) { return; }
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr.scenario-row"));
  var counter = document.getElementById("filter-count");
  function has(row, name, value) {
    return (row.getAttribute("data-" + name) || "").split(" ").indexOf(value) >= 0;
  }
  function statuses() {
    var boxes = form.querySelectorAll("input[name=status]");
    var picked = [];
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) { picked.push(boxes[i].value); }
    }
    return picked;
  }
  function apply() {
    var picked = statuses();
    var owasp = form.querySelector("select[name=owasp]").value;
    var severity = form.querySelector("select[name=severity]").value;
    var shown = 0;
    for (var i = 0; i < rows.length; i += 1) {
      var row = rows[i];
      var visible = true;
      if (picked.length > 0) {
        visible = false;
        for (var j = 0; j < picked.length; j += 1) {
          if (has(row, "status", picked[j])) { visible = true; }
        }
      }
      if (visible && owasp && !has(row, "owasp", owasp)) { visible = false; }
      if (visible && severity && !has(row, "severity", severity)) { visible = false; }
      row.hidden = !visible;
      if (visible) { shown += 1; }
    }
    if (counter) { counter.textContent = shown + " / " + rows.length + " scenarios shown"; }
  }
  function reset() {
    var boxes = form.querySelectorAll("input[name=status]");
    for (var i = 0; i < boxes.length; i += 1) { boxes[i].checked = false; }
    form.querySelector("select[name=owasp]").value = "";
    form.querySelector("select[name=severity]").value = "";
    apply();
  }
  form.addEventListener("change", apply);
  var button = document.getElementById("filter-reset");
  if (button) { button.addEventListener("click", reset); }
})();
"""
