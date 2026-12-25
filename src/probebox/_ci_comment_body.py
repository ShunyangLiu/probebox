"""The fixed-field sticky-comment body written by the GitHub comment job of `probebox init --ci github`."""

from __future__ import annotations

SCRIPT = r"""
import os
import re
from urllib.parse import urlsplit

MAX_CHARS = 2000
EXIT_MEANINGS = {
    "0": "no gate tripped",
    "1": "a security gate tripped, or a finding or regression needs fixing",
    "2": "a gate, error, coverage, benign-regression or baseline check returned 2",
    "3": "the scan was truncated by budget",
}
OUTCOMES = ("success", "failure", "cancelled", "skipped")
RUN_PATH = re.compile(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+")


def setting(name):
    return os.environ.get(name, "").strip()


def run_link(value):
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment:
        return None
    if not RUN_PATH.fullmatch(parts.path):
        return None
    return value


exit_code = setting("PROBEBOX_EXIT_CODE")
outcome = setting("PROBEBOX_STEP_OUTCOME")
lines = ["## ProbeBox scan", ""]
if re.fullmatch(r"[0-3]", exit_code):
    lines.append("- **ProbeBox CLI exit code:** `%s` (%s)." % (exit_code, EXIT_MEANINGS[exit_code]))
else:
    lines.append("- **ProbeBox CLI exit code:** not reported.")
if outcome in OUTCOMES:
    lines.append("- **Step outcome:** `%s`." % outcome)
link = run_link(setting("PROBEBOX_RUN_URL"))
where = "the `probebox` job's Job Summary and the `probebox-reports` artifact"
if link:
    lines.append("- **Details:** [this workflow run](%s) - see %s." % (link, where))
else:
    lines.append("- **Details:** see %s in this workflow run." % where)
body = "\n".join(lines)[:MAX_CHARS] + "\n"
with open(os.environ["PROBEBOX_COMMENT_FILE"], "w", encoding="utf-8") as handle:
    handle.write(body)
"""
