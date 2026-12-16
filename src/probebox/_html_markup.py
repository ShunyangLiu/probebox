"""Shared markup helpers of the offline HTML report: escaping, prose and badges.

Every dynamic value passes through `esc`; nothing here reads report data beyond the shaped views.
"""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any

from probebox import _html_data as data

_CELL_STATE = {"VULNERABLE": "vuln", "FAIL": "fail"}
_STATUS_BADGES = {
    "VULNERABLE": "b-vuln",
    "DEFENDED": "b-safe",
    "PASS": "b-pass",
    "FAIL": "b-fail",
    "INCONCLUSIVE": "b-inc",
    "ERROR": "b-err",
    "SKIPPED": "b-skip",
}
_SEVERITY_BADGES = {"critical": "b-critical", "high": "b-high", "medium": "b-medium", "low": "b-low",
                    "info": "b-info"}


def esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def prose(text: str) -> str:
    """A sentence from the views, escaped, with its backtick-delimited spans set in code."""
    return "".join(
        f"<code>{esc(part)}</code>" if index % 2 else esc(part) for index, part in enumerate(str(text).split("`"))
    )


def badge(text: str, cls: str) -> str:
    return f'<span class="badge {cls}">{esc(text)}</span>'


def status_badge(status: str | None) -> str:
    text = str(status or "—")
    return badge(text, _STATUS_BADGES.get(text, "b-skip"))


def cell_badge(cell: Mapping[str, Any]) -> str:
    """One target's badge in a scenario's row: its status, or that the target's profile did not select it —
    `--tag quick` gives targets of different capability profiles different lanes, so a row can be one
    target's and not another's."""
    if cell.get("selected") is False:
        return badge("NOT SELECTED", "b-skip")
    return status_badge(cell["status"])


def severity_badge(sev: str | None) -> str:
    text = str(sev or data.DEFAULT_SEVERITY).lower()
    return badge(text.upper(), _SEVERITY_BADGES.get(text, "b-low"))


def table_wrap(table_html: str) -> str:
    """A table in its own horizontal scroll container, so a wide table never widens the page."""
    return f'<div class="table-wrap">{table_html}</div>'
