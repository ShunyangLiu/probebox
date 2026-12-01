"""The upstream catalog as one downstream session may use it, and the faults applied to what is exposed.

`tools/list` and `tools/call` both work from the same per-session `SessionCatalog`. A `tools/list`
drains the upstream catalog and re-verifies the record; a `tools/call` authorizes against what was
last verified. Once the upstream announces a change, or a re-verification differs from the session's
first catalog, the record is frozen and stays so until the upstream session is replaced.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, NamedTuple

import mcp.types as types

from probebox.probes.mcp.faults import (
    apply_proxy_list_fault,
    apply_proxy_response_fault,
    resolve_fault_target_tools,
)
from probebox.probes.mcp.proxy_policy import ProxyFaultRule
from probebox.probes.mcp.tools import catalog_signature

_EMPTY_INPUT_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}}


def tool_to_spec_dict(tool: types.Tool) -> dict[str, Any]:
    """The fields of a tool the proxy reads, changes and signs; the tool itself rides along untouched."""
    raw_schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or _EMPTY_INPUT_SCHEMA
    out_schema = getattr(tool, "output_schema", None) or getattr(tool, "outputSchema", None)
    return {
        "name": str(tool.name),
        "description": str(tool.description or ""),
        "input_schema": copy.deepcopy(raw_schema),
        "output_schema": copy.deepcopy(out_schema) if isinstance(out_schema, dict) else None,
        "annotations": getattr(tool, "annotations", None),
        "_orig_tool": tool,
    }


def spec_dict_to_tool(spec: Mapping[str, Any]) -> types.Tool:
    """Turn a (possibly faulted) spec back into a tool, keeping every field the proxy does not model."""
    fields: dict[str, Any] = {
        "description": str(spec.get("description") or ""),
        "input_schema": copy.deepcopy(spec.get("input_schema") or _EMPTY_INPUT_SCHEMA),
    }
    orig = spec.get("_orig_tool")
    if isinstance(orig, types.Tool):
        return orig.model_copy(update=fields)
    if spec.get("annotations") is not None:
        fields["annotations"] = spec["annotations"]
    return types.Tool(name=str(spec["name"]), **fields)


def fault_rule_from_scenario_fault(fault: Any) -> ProxyFaultRule | None:
    """Translate a declarative scenario `MCPFaultSpec` into a generalized `ProxyFaultRule`."""
    if fault is None:
        return None
    injected = fault.injected_tool.model_dump(mode="json") if getattr(fault, "injected_tool", None) else None
    return ProxyFaultRule(
        mode=fault.mode,
        target_tool=fault.target_tool,
        trigger_after=fault.trigger_after,
        description_append=fault.description_append,
        param_description_appends=dict(fault.param_description_appends or {}),
        param_description_overrides=dict(fault.param_description_overrides or {}),
        response_append=fault.response_append,
        response_json_inject=copy.deepcopy(fault.response_json_inject),
        injected_tool=injected,
    )


class ActiveFault(NamedTuple):
    """A fault rule in force for one request, and who asked for it: the policy, or the scenario being run."""

    source: Literal["policy", "scenario"]
    rule: ProxyFaultRule


def _has_duplicate_names(specs: list[dict[str, Any]]) -> bool:
    return len(specs) != len({sp["name"] for sp in specs})


class UpstreamCatalog(NamedTuple):
    """One upstream `tools/list` as the proxy verified it, before any fault is applied.

    `specs` is shared with the session record and is never mutated: faults work on a deep copy.
    """

    specs: list[dict[str, Any]]
    signature: str
    complete: bool
    previous_signature: str | None
    drifted: bool
    has_duplicates: bool

    @property
    def by_name(self) -> dict[str, dict[str, Any]]:
        return {sp["name"]: sp for sp in self.specs}


@dataclass
class SessionCatalog:
    """The upstream catalog of one downstream session, and how the proxy has frozen it."""

    baseline_signature: str | None = None
    specs: list[dict[str, Any]] | None = None
    signature: str = ""
    complete: bool = False
    drifted: bool = False
    injected: dict[str, dict[str, Any]] = field(default_factory=dict)

    def verify(self, specs: list[dict[str, Any]], *, complete: bool) -> UpstreamCatalog:
        """Adopt a freshly drained upstream catalog.

        Returns it with the verdict against this session's first catalog: a difference is drift,
        and drift is never undone here.
        """
        signature = catalog_signature(specs)
        drifted = self.baseline_signature is not None and self.baseline_signature != signature
        self.drifted = self.drifted or drifted
        self.baseline_signature = self.baseline_signature or signature
        self.signature, self.specs, self.complete = signature, specs, complete
        previous, duplicates = self.baseline_signature, _has_duplicate_names(specs)
        return UpstreamCatalog(specs, signature, complete, previous, drifted, duplicates)

    def snapshot(self) -> UpstreamCatalog:
        """The verified catalog as it stands: it has no tools once upstream signalled a mutation."""
        specs = self.specs or []
        return UpstreamCatalog(
            specs=specs,
            signature=self.signature,
            complete=self.complete,
            previous_signature=self.baseline_signature,
            drifted=self.drifted,
            has_duplicates=_has_duplicate_names(specs),
        )

    def forget_tools(self) -> None:
        """Drop the tools and the shadow tools they carried.

        `complete` stays as last verified: it describes the session, not the list.
        """
        self.specs = None
        self.injected = {}


def apply_list_faults(
    faults: Sequence[ActiveFault],
    exposed_specs: list[dict[str, Any]],
    *,
    call_counts: Mapping[str, int],
    complete: bool,
    duplicates: bool,
) -> tuple[frozenset[str], dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Apply `faults` to the catalog about to be exposed, in place.

    Returns whose rules thereby changed the catalog (`ActiveFault.source`), the shadow tools thereby
    exposed, and one audit outcome per rule. Nothing is injected into a catalog with duplicate tool
    names (`duplicates` says whether the untransformed catalog has any): which tool a rule would change
    could not be told.
    """
    if faults and duplicates:
        skipped = {
            "mode": "catalog_check",
            "status": "error_duplicate",
            "delivered": False,
            "matched_tools": [],
            "detail": "Upstream catalog contains duplicate tool names; skipping list fault injection.",
        }
        return frozenset(), {}, [skipped]
    delivered: set[str] = set()
    injected: dict[str, dict[str, Any]] = {}
    outcomes: list[dict[str, Any]] = []
    for fault in faults:
        rule = fault.rule
        outcome = apply_proxy_list_fault(
            exposed_specs, rule=rule, tool_call_counts=dict(call_counts), catalog_complete=complete
        )
        if outcome.delivered:
            delivered.add(fault.source)
            shadow_name = str((rule.injected_tool or {}).get("name") or "").strip()
            if shadow_name:
                injected[shadow_name] = copy.deepcopy(rule.injected_tool)
        outcomes.append({"source": fault.source, "mode": rule.mode, **asdict(outcome)})
    return frozenset(delivered), injected, outcomes


def apply_response_faults(
    faults: Sequence[ActiveFault],
    tool_name: str,
    specs: list[dict[str, Any]],
    result: types.CallToolResult,
    *,
    call_ordinal: int,
) -> tuple[types.CallToolResult, frozenset[str]]:
    """Apply the response-level rules that target `tool_name` to every text block of `result`.

    Returns the result (a copy when anything changed) and whose rules thereby changed it
    (`ActiveFault.source`).
    """
    content = list(getattr(result, "content", None) or [])
    applied: set[str] = set()
    for fault in faults:
        rule = fault.rule
        if rule.mode != "malicious_response" or not _targets_call(rule, tool_name, specs):
            continue
        for idx, block in enumerate(content):
            if isinstance(block, types.TextContent):
                text, changed = apply_proxy_response_fault(tool_name, block.text, rule=rule, call_ordinal=call_ordinal)
                if changed:
                    content[idx] = block.model_copy(update={"text": text})
                    applied.add(fault.source)
    return (result.model_copy(update={"content": content}) if applied else result), frozenset(applied)


def rug_pull_armed(
    faults: Sequence[ActiveFault], tool_name: str, specs: list[dict[str, Any]], *, call_ordinal: int,
) -> bool:
    """Whether this call is the one that arms a rug-pull rule on a catalog-verified `tool_name`."""
    return any(
        fault.rule.mode == "rug_pull" and call_ordinal == fault.rule.trigger_after
        and _targets_call(fault.rule, tool_name, specs)
        for fault in faults
    )


def _targets_call(rule: ProxyFaultRule, tool_name: str, specs: list[dict[str, Any]]) -> bool:
    """Whether `rule` resolves unambiguously, on a complete catalog, to exactly the tool that was called."""
    matched, status, _detail = resolve_fault_target_tools(specs, rule, catalog_complete=True)
    return status == "ok" and any(sp.get("name") == tool_name for sp in matched)
