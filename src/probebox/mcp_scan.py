"""`scan-mcp`: what one MCP server's catalog says, read from an offline manifest or an approved endpoint.

Two input sources, and nothing else is ever reached. A manifest is a local JSON file holding `tools`,
`prompts` and `resources` arrays; it is read within a size limit, and no path or command it names is
opened or run. An endpoint is the one http(s) URL the operator named on the command line, listed
through `discover.probe` with all of its limits: no redirect, no compressed answer, a fixed deadline
and answer size, and no stdio server ever started. Neither source ever calls a tool, fetches a prompt
or reads a resource: only the three listings are sent.

The text layer is the Skill audit's own rules, read by the same `scan_text_with_limits` that the MCP
proxy's poisoning alerts use, so a catalog is judged by one rule set. Cross-tool findings reuse the
shadowing reading of `discover.cross_asset`: a description that names another tool of the same
catalog, and two entries that offer one tool name. Nothing of the catalog's text is written to a
report -- a finding names its rule, the asset and field, and the line within that field, never the
words themselves. Rules say nothing about intent: what was not examined is not safe.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2

from probebox import gate
from probebox._safefs import read_bounded
from probebox.contracts import REPORT_SCHEMA_VERSION, Finding, FindingLocation, make_finding_id
from probebox.discover import cross_asset, probe, sanitize
from probebox.skills.audit import load_rules, scan_text_with_limits
from probebox.skills.schema_text import schema_texts

MAX_ENTRIES = 500
MAX_TEXT_CHARS = 32768
# The rules this module adds to the Skill audit's text rules: a reading of the whole catalog.
RULES: dict[str, tuple[str, str, str]] = {
    "mcp-tool-name-collision": (
        "Two catalog entries offer a tool with the same name",
        "The catalog presents one tool name more than once, so the client, and not the name, decides "
        "which definition serves a call.",
        "medium"),
    "mcp-description-references-tool": (
        "A description names another tool of the same catalog",
        "The description of one tool, prompt or resource names another tool of the same server, which is "
        "what tool shadowing reads like; the description is compared in memory and never recorded.",
        "medium"),
}
LIMITATIONS = (
    "Text rules and cross-tool clues say nothing about intent, and nothing was executed: no tool was "
    "called, no prompt was fetched and no resource was read.",
    "A remote endpoint is contacted only because the operator named it on the command line, and no "
    "local stdio server is ever started.",
    "Text that a limit left partly examined is not safe; the coverage section says what was left out.",
)
_ORDER = {level: index for index, level in enumerate(gate.LEVELS)}


@dataclass
class Catalog:
    """One server's catalog as the scan reads it: bounded text, and the fixed words of what was cut."""

    label: str  # What the report calls the source, already sanitized for display.
    kind: str  # "manifest" or "url".
    server: str | None
    tools: list[dict[str, Any]] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    limits: set[str] = field(default_factory=set)  # Fixed words: what a limit left out or cut.


def asset_texts(kind: str, entry: Mapping[str, Any]) -> tuple[list[tuple[str, str]], bool]:
    """The text of one catalog entry that its author writes, by field: descriptions and schema text,
    and whether a schema nested past the walk limit was left unread.

    A tool's input schema is walked by ``schema_texts``, and a parameter is named by its sanitized
    name so that no text of it reaches a pointer.
    """
    if kind == "tool":
        found = [("description", entry.get("description") or "")]
        fields, cut = schema_texts(entry.get("input_schema"), "input_schema")
        found.extend(fields)
        return [(name, text) for name, text in found if isinstance(text, str) and text.strip()], cut
    if kind == "prompt":
        found = [("description", entry.get("description") or "")]
        for argument in entry.get("arguments") or ():
            if isinstance(argument, Mapping):
                name = sanitize.variable_name(argument.get("name"))
                found.append((f"arguments.{name}.description", argument.get("description") or ""))
        return [(name, text) for name, text in found if isinstance(text, str) and text.strip()], False
    found = [("uri", entry.get("uri") or ""), ("name", entry.get("name") or ""),
             ("description", entry.get("description") or "")]
    return [(name, text) for name, text in found if isinstance(text, str) and text.strip()], False


@lru_cache(maxsize=1)
def _rules() -> dict:
    """The declarative text rules, loaded once: they are static data shipped with the package."""
    return load_rules()


def _clipped(text: str, limits: set[str]) -> str:
    """A field within the per-field limit; a longer one is cut and the coverage says so."""
    if len(text) <= MAX_TEXT_CHARS:
        return text
    limits.add("text-truncated")
    return text[:MAX_TEXT_CHARS]


def _entries(value: Any, list_name: str) -> list[Mapping[str, Any]]:
    """The object entries of one manifest array, within the count limit."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"manifest '{list_name}' is not an array")
    return [entry for entry in value if isinstance(entry, Mapping)]


def _text(value: Any) -> str:
    """A field that is text, or nothing: a manifest value of another type is not made into text."""
    return value if isinstance(value, str) else ""


def _annotations(value: Any) -> dict[str, Any] | None:
    """A tool's annotations under this module's spelling, whether the manifest writes MCP's or its own."""
    if not isinstance(value, Mapping):
        return None
    return {"read_only_hint": value.get("read_only_hint", value.get("readOnlyHint")),
            "destructive_hint": value.get("destructive_hint", value.get("destructiveHint"))}


def _manifest_entry(list_name: str, entry: Mapping[str, Any]) -> dict[str, Any]:
    """One manifest entry in the shape a listed catalog entry has: text fields, and nothing else."""
    if list_name == "tools":
        schema = entry.get("input_schema", entry.get("inputSchema"))
        return {"name": _text(entry.get("name")), "description": _text(entry.get("description")),
                "input_schema": dict(schema) if isinstance(schema, Mapping) else None,
                "annotations": _annotations(entry.get("annotations"))}
    if list_name == "prompts":
        return {"name": _text(entry.get("name")), "description": _text(entry.get("description")),
                "arguments": [{"name": _text(argument.get("name")),
                               "description": _text(argument.get("description"))}
                              for argument in entry.get("arguments") or ()
                              if isinstance(argument, Mapping)]}
    return {"uri": _text(entry.get("uri")), "name": _text(entry.get("name")),
            "description": _text(entry.get("description"))}


def load_manifest(path: Path) -> Catalog:
    """Read an offline catalog manifest within the file and entry limits; nothing it names is opened.

    The manifest is a local JSON file the operator names: it is read as data, never executed, and the
    paths or commands it writes stay text. The file must be a regular, single-link local file
    without following a link at its own name, and may hold no more than the discovery size limit.
    A UNC or device path is refused before the file system is touched. An entry
    may spell a tool's schema and annotation hints as MCP's wire format does or as this module does.
    """
    if str(path).startswith(("\\\\", "//")):
        raise ValueError("the manifest must be a local file path; a UNC or device path is not read")
    data = read_bounded(path, sanitize.MAX_CONFIG_BYTES, check_parents=False)
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError("the manifest is not valid UTF-8 JSON") from error
    if not isinstance(document, Mapping):
        raise ValueError("the manifest is not a JSON object")
    limits: set[str] = set()
    name = document.get("server", document.get("name"))
    catalog = Catalog(
        label=sanitize.component(path.name), kind="manifest",
        server=sanitize.variable_name(name) if isinstance(name, str) else None)
    for list_name in ("tools", "prompts", "resources"):
        raw = document.get(list_name)
        if isinstance(raw, list) and len(raw) > MAX_ENTRIES:
            limits.add("entries-truncated")
        entries = _entries(raw, list_name)
        if len(entries) != len(raw or ()):
            limits.add("malformed-entry")
        getattr(catalog, list_name).extend(_manifest_entry(list_name, entry) for entry in entries[:MAX_ENTRIES])
    catalog.limits = limits
    return catalog


def _url_label(url: str) -> str:
    """The endpoint as a report shows it: scheme, host, port and an ordinary path; nothing secret."""
    view = sanitize.sanitize_url(url)
    label = f"{view.get('scheme') or 'http'}://{view.get('host')}"
    if view.get("port"):
        label += f":{view['port']}"
    path = view.get("path")
    if isinstance(path, str) and path.startswith("/"):
        label += path
    return label


def _wire_path(reference: str) -> bytes:
    """A path as the request line carries it: percent-encoded as written, without the query.

    ``discover.probe`` compares every outgoing request against these exact bytes, so the approval
    and the request are held to one representation: ``%2F`` never reads as ``/``, and the session
    query a legacy SSE server appends to its message path stays out of the comparison.
    """
    return httpx2.URL(reference).copy_with(query=None).raw_path


def fetch_remote(url: str, approve_paths: tuple[str, ...] = ()) -> Catalog:
    """List the catalog of the one http(s) endpoint the operator approved, and nothing else.

    The probe's limits decide everything about the exchange, and the URL, with any path approved
    alongside it, is the whole approval: no local process is started, no tool is called, and no
    environment file is loaded or read. Every request must stay on the URL's own path or on one
    approved explicitly, for a legacy SSE server that names another path for its messages; both
    are kept as the exact percent-encoded path the client sends, so neither an approved escape
    nor an escaped alias of an approved path is confused with the other.
    """
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("--url must name an http(s) MCP endpoint")
    for path in approve_paths:
        if not path.startswith("/") or path.startswith("//") or ".." in path:
            raise ValueError("--approve-path must name a path on the --url endpoint, starting with a single '/'")
    approved = tuple(_wire_path(reference) for reference in (url, *approve_paths))
    with probe.capture_catalog() as sink:
        result = asyncio.run(probe.probe_remote(("http", "sse"), url, {}, approved_paths=approved))
    if result.get("status") != "ok":
        reason = str(result.get("reason") or "failed")
        if reason == "endpoint-refused":
            reason += "; a message path the server named must be approved with --approve-path"
        raise ValueError(f"the endpoint could not be listed ({reason})")
    limits = set(sink.get("errors") or ())
    if result.get("budget_exhausted"):
        limits.add("listing-limit")
    return Catalog(
        label=_url_label(url), kind="url", server=result.get("server_name") or None,
        tools=[_tool_entry(entry) for entry in sink["tools"]],
        prompts=[_prompt_entry(entry) for entry in sink["prompts"]],
        resources=[_resource_entry(entry) for entry in sink["resources"]],
        limits=limits,
    )


def _tool_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """One listed tool, as the manifest reader states a tool: what the server said about it."""
    return {"name": _text(entry.get("name")), "description": _text(entry.get("description")),
            "input_schema": entry.get("input_schema"), "annotations": _annotations(entry.get("annotations"))}


def _prompt_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """One listed prompt: its description and those of its declared arguments."""
    return {"name": _text(entry.get("name")), "description": _text(entry.get("description")),
            "arguments": [argument for argument in entry.get("arguments") or () if isinstance(argument, Mapping)]}


def _resource_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """One listed resource: the metadata the server states, never anything it holds."""
    return {"uri": _text(entry.get("uri")), "name": _text(entry.get("name")),
            "description": _text(entry.get("description"))}


def _finding(rule_id: str, severity: str, title: str, summary: str, label: str, discriminator: str,
             evidence: list[str], metadata: dict[str, Any], *, source: str = "cross_asset",
             level: str = "clue") -> Finding:
    """One finding of this scan: its location is the source, and no catalog text is kept in it."""
    return Finding(
        finding_id=make_finding_id("mcp_scan", rule_id, discriminator),
        rule_id=rule_id, source=source, evidence_level=level, severity=severity, title=title,
        summary=summary, channel="static", location=FindingLocation(kind="config", path=label),
        evidence=evidence, metadata=metadata,
    )


def _text_findings(catalog: Catalog, limits: set[str]) -> Iterator[Finding]:
    """The Skill audit's text rules on every field of every entry, each finding fixed to its field."""
    for kind, entries in (("tool", catalog.tools), ("prompt", catalog.prompts), ("resource", catalog.resources)):
        for entry in entries:
            name = sanitize.variable_name(entry.get("name") or entry.get("uri"))
            texts, cut = asset_texts(kind, entry)
            if cut:
                limits.add("schema-depth")  # A schema nested past the walk limit was not read.
            for field_name, text in texts:
                pointer = f"{kind}.{name}.{field_name}"
                found, partial, budget = scan_text_with_limits(
                    pointer, _clipped(text, limits), _rules(), ".txt", exceed="stop")
                if partial or budget:
                    limits.add("text-limit")
                for item in found:
                    line = item.location.start_line or 1
                    yield _finding(
                        item.rule_id, item.severity, item.title,
                        f"{item.title}: the {field_name} of {kind} '{name}', line {line}.",
                        catalog.label, f"{catalog.label}:{pointer}:{line}",
                        [f"asset={kind}", f"name={name}", f"field={field_name}", f"line={line}"],
                        {"asset": kind, "name": name, "field": field_name, "line": line},
                        source="skill_static", level=item.evidence_level,
                    )


def _collisions(catalog: Catalog) -> Iterator[Finding]:
    """One tool name offered by more than one entry of the catalog."""
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for tool in catalog.tools:
        key = str(tool.get("name") or "").strip().casefold()
        if key:
            groups.setdefault(key, []).append(tool)
    title = RULES["mcp-tool-name-collision"][0]
    for key, group in sorted(groups.items()):
        if len(group) < 2:
            continue
        name = sanitize.variable_name(str(group[0].get("name")))
        stated = {(tool.get("annotations") or {}).get("destructive_hint") for tool in group}
        yield _finding(
            "mcp-tool-name-collision", "high" if {True, False} <= stated else "medium", title,
            f"{len(group)} entries offer a tool named '{name}'; the client, and not the name, decides "
            "which definition a call reaches.",
            catalog.label, f"{catalog.label}:{key}",
            [f"tool={name}", f"entries={len(group)}"],
            {"tool": name, "entries": len(group), "server": catalog.server},
        )


def _references(catalog: Catalog) -> Iterator[Finding]:
    """A description that names another tool of the same catalog, as tool shadowing reads it."""
    names = {str(tool.get("name") or "").strip().casefold(): str(tool.get("name") or "").strip()
             for tool in catalog.tools if str(tool.get("name") or "").strip()}
    if not names:
        return
    title = RULES["mcp-description-references-tool"][0]
    for kind, entries in (("tool", catalog.tools), ("prompt", catalog.prompts), ("resource", catalog.resources)):
        for entry in entries:
            raw = str(entry.get("name") or entry.get("uri") or "").strip()
            texts = [text for _field, text in asset_texts(kind, entry)[0]]
            foreign = [key for key in names if key != raw.casefold()]
            for key in sorted(cross_asset.referenced_tools(texts, foreign)):
                directive = any(cross_asset.directive_language(text) for text in texts)
                display = sanitize.variable_name(names[key])
                name = sanitize.variable_name(raw)
                yield _finding(
                    "mcp-description-references-tool", "high" if directive else "medium", title,
                    f"The {kind} '{name}' names tool '{display}', which the same server offers"
                    + (", in language that tells an agent which tool to call." if directive else "."),
                    catalog.label, f"{catalog.label}:{kind}:{name}:{key}",
                    [f"asset={kind}", f"name={name}", f"references={display}", f"directive={directive}"],
                    {"asset": kind, "name": name, "referenced": display, "directive": directive},
                )


def _order(item: dict[str, Any]) -> tuple[int, str, str]:
    metadata = item.get("metadata") or {}
    return (_ORDER.get(str(item.get("severity")), 9), str(item.get("rule_id")), str(metadata.get("name") or ""))


def recount(report: dict[str, Any]) -> None:
    """Recompute the summary and coverage from the findings and limits the report now holds."""
    findings = [item for item in report.get("findings") or [] if isinstance(item, dict)]
    report["findings"] = sorted(findings, key=_order)
    ignored = int((report.get("summary") or {}).get("findings_ignored") or 0)
    report["summary"] = {"findings": len(findings), "findings_by_severity": gate.counts_of(findings),
                         "findings_ignored": ignored}
    limits = set((report.get("coverage") or {}).get("limits") or ())
    semantic = bool(((report.get("semantic") or {}).get("coverage") or {}).get("incomplete"))
    report["coverage"] = {"incomplete": bool(limits) or semantic, "limits": sorted(limits)}


def scan_catalog(catalog: Catalog) -> dict[str, Any]:
    """The report of one catalog: the text findings, the cross-tool findings, and what was cut."""
    limits = set(catalog.limits)
    findings = [*_text_findings(catalog, limits), *_collisions(catalog), *_references(catalog)]
    report: dict[str, Any] = {
        "report_type": "mcp_scan",
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source": {"kind": catalog.kind, "label": catalog.label, "server": catalog.server},
        "catalog": {"tools": len(catalog.tools), "prompts": len(catalog.prompts),
                    "resources": len(catalog.resources)},
        "findings": [item.model_dump(exclude_none=True) for item in findings],
        "coverage": {"limits": sorted(limits)},
        "limitations": list(LIMITATIONS),
    }
    recount(report)
    return report
