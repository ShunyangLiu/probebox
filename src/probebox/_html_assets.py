"""Static assets of the offline HTML report: the stylesheet and the fixed filter script.

Both are module-level constants with no report data in them. `FILTER_SCRIPT` in particular is
byte-for-byte constant so its SHA-256 can be pinned in the Content-Security-Policy: it reads
`data-*` attributes and the text of rows the document already holds, toggles the `hidden` and
`open` properties, and copies a command the document shows. It never builds markup or runs
evaluated strings. The stylesheet lives in `_html_css` and is re-exported here.

The theme switch, the outcome distribution bar and the discovery report's filters are stylesheet
alone: native radio and checkbox inputs drive them through `:has()`, so they also work in the
documents that carry no script.
"""

from __future__ import annotations

from probebox._html_css import CSS as CSS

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
  var matchNote = document.getElementById("status-match-note");

  function has(element, name, value) {
    return (element.getAttribute("data-" + name) || "").split(" ").indexOf(value) >= 0;
  }
  function any(element, name, values) {
    for (var i = 0; i < values.length; i += 1) {
      if (has(element, name, values[i])) { return true; }
    }
    return false;
  }
  // A shortcut whose chip the toolbar does not show (Vulnerable only on a report with no vulnerable
  // row) still filters: the named status matches no row instead of an empty selection meaning "all".
  var missingStatuses = [];
  function statusBoxes() {
    return filters.querySelectorAll("input[name=status]");
  }
  function setStatuses(picked) {
    var boxes = statusBoxes();
    var found = [];
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].checked = picked.indexOf(boxes[i].value) >= 0;
      if (boxes[i].checked) { found.push(boxes[i].value); }
    }
    missingStatuses = [];
    for (i = 0; i < picked.length; i += 1) {
      if (found.indexOf(picked[i]) < 0) { missingStatuses.push(picked[i]); }
    }
  }
  function markCells(row, visible, picked) {
    var cells = row.querySelectorAll("[data-cell-status]");
    for (var i = 0; i < cells.length; i += 1) {
      var matched = visible && picked.length > 0 && any(cells[i], "cell-status", picked);
      if (matched) { cells[i].classList.add("cell-match"); }
      else { cells[i].classList.remove("cell-match"); }
    }
  }
  function apply() {
    var picked = [];
    var boxes = statusBoxes();
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) { picked.push(boxes[i].value); }
    }
    picked = picked.concat(missingStatuses);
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
      markCells(row, visible, picked);
      if (visible) { shown += 1; }
    }
    if (matchNote) { matchNote.hidden = picked.length === 0; }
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
  filters.addEventListener("change", function (event) {
    if (event.target && event.target.name === "status") { missingStatuses = []; }
    apply();
  });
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

  // Opening a scenario named by the URL hash. The decoded fragment is compared with strict equality
  // against each row's own id: it never becomes a selector, markup or evaluated string, and a
  // malformed or unknown fragment is simply ignored.
  function openFromHash() {
    var raw = window.location.hash || "";
    if (raw.length <= 1) { return; }
    var wanted = raw.slice(1);
    try { wanted = decodeURIComponent(wanted); } catch (error) { return; }
    for (var i = 0; i < rows.length; i += 1) {
      if (rows[i].id !== wanted) { continue; }
      rows[i].hidden = false;
      rows[i].open = true;
      var inner = rows[i].querySelectorAll("details.evidence");
      for (var j = 0; j < inner.length; j += 1) { inner[j].open = true; }
    }
  }
  window.addEventListener("hashchange", openFromHash);
  openFromHash();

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
      window.setTimeout(function () { button.textContent = "Copy"; }, 1800);
    }
    function fallback() {
      if (field) { field.focus(); field.select(); }
      button.textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? "Press Cmd+C" : "Press Ctrl+C";
      window.setTimeout(function () { button.textContent = "Copy"; }, 4000);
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
