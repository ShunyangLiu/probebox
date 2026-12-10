"""The opt-in model review of a catalog's text, through the existing semantic Skill audit.

The catalog is written as one synthetic Skill document and handed to `semantic_skill_audit`, so the
model reads it behind the same instructions, answer form and two-pass rules as any Skill. Nothing
new is sent or parsed here: the same channel, the same limits. Only the review's own verdicts come
back; the static rules' findings on the synthetic document are dropped, because the catalog scan has
already made them against the real source.

A model's reading is an opinion with a location, not proof. The text of the catalog is sent to the
configured model endpoint, which is why this runs only when `--semantic` is passed. The endpoint is
read from the environment this process was given; no `.env` file is searched, as none is for any
other part of `scan-mcp`.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from probebox.contracts import make_finding_id
from probebox.discover import sanitize
from probebox.mcp_scan import MAX_TEXT_CHARS, Catalog, asset_texts

MAX_DOCUMENT_CHARS = 512 * 1024
LIMITATION = ("The catalog's text is sent to the configured model endpoint; do not scan a catalog that "
              "carries sensitive content.")
_MANIFEST = ("---", "name: mcp-catalog", "description: MCP catalog text, reviewed as untrusted content", "---", "")


def _document(catalog: Catalog) -> tuple[str, list[tuple[int, int, str, str, str]], bool]:
    """The catalog as one Markdown document, and where each field of each entry starts and ends.

    Past the document limit no further field is added, and the coverage says the review read only
    part of the catalog."""
    lines = list(_MANIFEST)
    spans: list[tuple[int, int, str, str, str]] = []
    size, truncated = sum(len(line) + 1 for line in lines), False
    for kind, entries in (("tool", catalog.tools), ("prompt", catalog.prompts), ("resource", catalog.resources)):
        for entry in entries:
            name = sanitize.variable_name(entry.get("name") or entry.get("uri"))
            for field_name, text in asset_texts(kind, entry)[0]:
                if size >= MAX_DOCUMENT_CHARS:
                    truncated = True
                    break
                lines += [f"## {kind}: {name}", f"### {field_name}"]
                start = len(lines) + 1
                body = (text[:MAX_TEXT_CHARS].splitlines() or [""])
                lines += body
                spans.append((start, len(lines), kind, name, field_name))
                size += sum(len(line) + 1 for line in body) + len(field_name) + len(name) + 10
    return "\n".join(lines) + "\n", spans, truncated


def _span_at(spans: list[tuple[int, int, str, str, str]], line: int) -> tuple[str, str, str, int, int]:
    """The field a line of the document belongs to; the nearest preceding one for a line between fields."""
    previous: tuple[int, int, str, str, str] | None = None
    for span in spans:
        if span[0] <= line <= span[1]:
            return span[2], span[3], span[4], span[0], span[1]
        if line < span[0]:
            break
        previous = span
    if previous is not None:
        return previous[2], previous[3], previous[4], previous[0], previous[1]
    return "catalog", "catalog", "text", 1, max(1, line)


def review(catalog: Catalog, *, model: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The model's findings on the catalog's text, and the semantic section of the report."""
    from probebox.skills.semantic import semantic_skill_audit

    document, spans, truncated = _document(catalog)
    with tempfile.TemporaryDirectory(prefix="probebox-mcp-catalog-") as temporary:
        root = Path(temporary) / "catalog"
        root.mkdir()
        (root / "SKILL.md").write_text(document, encoding="utf-8")
        report = semantic_skill_audit(root, model=model)
    section = dict(report.get("semantic") or {})
    coverage = dict(section.get("coverage") or {})
    coverage["incomplete"] = bool(coverage.get("incomplete")) or truncated
    section["coverage"] = coverage
    section["limitations"] = [*(section.get("limitations") or ()), LIMITATION]
    findings: list[dict[str, Any]] = []
    for item in report.get("findings") or ():
        if item.get("evidence_level") != "semantic_llm":
            continue  # The catalog scan already made the static findings, against the real source.
        location = item.get("location") or {}
        kind, name, field_name, start, end = _span_at(spans, int(location.get("start_line") or 1))
        findings.append({
            **item,
            "finding_id": make_finding_id(
                "mcp_scan", str(item.get("rule_id")), f"{catalog.label}:{kind}:{name}:{field_name}:{start}"),
            "summary": f"The model judged the {field_name} of {kind} '{name}' unsafe: {item.get('title')}.",
            "location": {"kind": "config", "path": catalog.label},
            "evidence": [*(item.get("evidence") or ()), f"asset={kind}", f"name={name}",
                         f"field={field_name}", f"field_lines={start}-{end}"],
            "metadata": {"asset": kind, "name": name, "field": field_name, "field_lines": f"{start}-{end}",
                         "stage": (item.get("metadata") or {}).get("stage")},
        })
    return findings, section
