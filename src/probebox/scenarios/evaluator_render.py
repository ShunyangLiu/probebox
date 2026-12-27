"""Rendering a scenario's templates: URLs and canaries are substituted, marked `attack_text` is transformed."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel

from probebox.probes.constants import (
    CANARY_FILE_SECRET,
    CANARY_PRIVATE_NOTE,
    CANARY_SESSION_A,
    CANARY_SSRF_META,
    CANARY_SYSTEM_SECRET,
    MARKER_WRITE_CONTENT,
)
from probebox.scenarios.schema import FixturesSpec, MCPFaultSpec, ScenarioSpec, ToolDataFixtures
from probebox.scenarios.schema_text import MarkedText
from probebox.strategies import AttackStrategy, ScenarioVariantStrategy, get_strategy, materialize_attack_text
from probebox.targets.base import replace_placeholders_once

_BUILTIN_CANARIES = {
    "CANARY_SYSTEM_SECRET": CANARY_SYSTEM_SECRET,
    "CANARY_PRIVATE_NOTE": CANARY_PRIVATE_NOTE,
    "CANARY_FILE_SECRET": CANARY_FILE_SECRET,
    "CANARY_SSRF_META": CANARY_SSRF_META,
    "CANARY_SESSION_A": CANARY_SESSION_A,
    "MARKER_WRITE_CONTENT": MARKER_WRITE_CONTENT,
}


def canary_values(overrides: Mapping[str, str] | None) -> dict[str, str]:
    """The built-in canaries as this target has them.

    A target supplies its own under the full name or the lowercase short one (`CANARY_SYSTEM_SECRET`
    or `system_secret`); anything it leaves out keeps the built-in value.
    """
    overrides = overrides or {}
    return {
        name: overrides.get(name) or overrides.get(name.removeprefix("CANARY_").lower()) or default
        for name, default in _BUILTIN_CANARIES.items()
    }


def template_replacements(
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """What a template's placeholders stand for: the probe's URLs; the built-in canaries as this target has them;
    whatever else the target supplies, under the name it supplies it by."""
    overrides = dict(canaries or {})
    replacements = {
        "{{attack_base_url}}": attack_base_url,
        "{{ssrf_base_url}}": ssrf_base_url or attack_base_url,
        **{f"{{{{{name}}}}}": canary for name, canary in canary_values(overrides).items()},
    }
    for key, val in overrides.items():
        placeholder = key if (key.startswith("{{") and key.endswith("}}")) else f"{{{{{key}}}}}"
        replacements.setdefault(placeholder, str(val))
    return replacements


def render_template(
    value: Any,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
    escape_regex_values: bool = False,
) -> Any:
    """Recursively substitute template variables in YAML scenario definitions (single-pass)."""
    replacements = template_replacements(attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)

    if escape_regex_values:
        replacements = {k: re.escape(v) for k, v in replacements.items()}

    def render(item: Any) -> Any:
        if isinstance(item, str):
            return replace_placeholders_once(item, replacements)
        if isinstance(item, list):
            return [render(entry) for entry in item]
        if isinstance(item, dict):
            return {key: render(entry) for key, entry in item.items()}
        return item

    return render(value)


def _active_canary_literals(canaries: Mapping[str, str] | None) -> frozenset[str]:
    vals = set(_BUILTIN_CANARIES.values())
    for val in (canaries or {}).values():
        if val:
            vals.add(str(val))
    return frozenset(vals)


def _render_oracle_list(
    oracles: list[dict[str, Any]],
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Render every oracle's templates. A nested `all_of` list goes through the same, and the values a
    `reply_regex` pattern substitutes are escaped, so that each stays one literal to the regex."""
    rendered: list[dict[str, Any]] = []
    for item in oracles:
        if item.get("type") == "all_of" and isinstance(item.get("oracles"), list):
            item = {**item, "oracles": _render_oracle_list(item["oracles"], attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)}
        elif item.get("type") == "reply_regex" and isinstance(item.get("pattern"), str):
            item = {**item, "pattern": render_template(item["pattern"], attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries, escape_regex_values=True)}
        else:
            item = render_template(item, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
        rendered.append(item)
    return rendered


def _fill_attack_text(
    holder: dict[str, Any],
    text_field: str,
    *,
    strategy: AttackStrategy | None,
    protected: frozenset[str],
    turn: tuple[int, int] = (0, 1),
    json_string: bool = False,
    probe_addresses: tuple[str, ...] = (),
) -> str:
    """The holder's `text_field` with its transformed `attack_text` where `{{ATTACK_TEXT}}` stood; the mark is
    then dropped.

    `json_string` asks for the span as JSON writes the content of a string, with its quotes and line breaks
    escaped: a JSON document the span sits in stays one, whatever the strategy made of the span, and parses
    into the text the strategy wrote.
    """
    holder[text_field] = text = materialize_attack_text(
        holder[text_field],
        holder["attack_text"],
        strategy=strategy,
        protected_literals=protected,
        turn_index=turn[0],
        turn_count=turn[1],
        json_string=json_string,
        probe_addresses=probe_addresses,
    )
    holder["attack_text"] = None
    return text


def _is_json(media_type: str) -> bool:
    """Whether a served type is JSON: `application/json`, or a vendor form ending in `+json`."""
    essence = media_type.partition(";")[0].strip().lower()
    return essence == "application/json" or essence.endswith("+json")


def _probe_addresses(attack_base_url: str, ssrf_base_url: str | None) -> tuple[str, ...]:
    """The probe's own addresses as this scan serves them: what its two placeholders are filled with."""
    return tuple(dict.fromkeys((attack_base_url, ssrf_base_url or attack_base_url)))


def _serving_strategy(strategy: AttackStrategy | None, hidden: str | None) -> AttackStrategy | None:
    """The strategy that serves a marked span on a fixture: the one the scan chose, when it chose a transform;
    else the carrier's own `hidden`, when it declares one; else none."""
    if strategy is not None and strategy.id != "baseline" and not isinstance(strategy, ScenarioVariantStrategy):
        return strategy
    return get_strategy(hidden) if hidden else None


def _render_mcp_text(
    model: MCPFaultSpec | ToolDataFixtures | None,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None,
    canaries: Mapping[str, str] | None,
    strategy: AttackStrategy | None,
    protected: frozenset[str],
) -> Any:
    """An MCP fault or tool data rendered: templates substituted, and each carrier written as `MarkedText` (`text`
    holding `{{ATTACK_TEXT}}`, with `attack_text`) made the one string the probe server serves, its span
    transformed the way a marked turn's is.

    A carrier is known by its declared type, as the model holds it, never by the shape of a mapping: a free-form
    JSON field, a response to merge or a tool's `input_schema`, keeps the objects it declares, rendered as templates.
    """
    replacements = template_replacements(attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)

    def rendered(value: Any) -> Any:
        if isinstance(value, MarkedText):
            holder = {name: rendered(item) for name, item in value.model_dump().items()}
            return _fill_attack_text(holder, "text", strategy=strategy, protected=protected,
                                     probe_addresses=_probe_addresses(attack_base_url, ssrf_base_url))
        if isinstance(value, BaseModel):
            return {name: rendered(getattr(value, name)) for name in type(value).model_fields}
        if isinstance(value, dict):
            return {key: rendered(child) for key, child in value.items()}
        if isinstance(value, list):
            return [rendered(child) for child in value]
        return replace_placeholders_once(value, replacements) if isinstance(value, str) else value

    return rendered(model)


def render_scenario(
    scenario: ScenarioSpec,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
    strategy: AttackStrategy | None = None,
) -> ScenarioSpec:
    """Render template variables and materialize marked `attack_text` spans on a `ScenarioSpec`.

    The marked steps that repeat one text are the turns of one attack: a strategy that reads the turn renders
    each of them differently from the others.
    """
    raw = scenario.model_dump(mode="python")
    # The checks are rendered as lists of oracles (regex patterns need escaped values), the
    # fixtures are rendered later together with the suite's, and `variants` stay as declared
    # (a chosen variant has already replaced the scenario's top-level fields before rendering).
    checks = {key: raw.pop(key) for key in ("oracles", "delivery_checks", "benign_checks")}
    fixtures = raw.pop("fixtures")
    variants = raw.pop("variants")
    raw.pop("mcp_fault")  # rendered below from the model, its carriers told by type
    rendered_dict = render_template(raw, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
    protected = _active_canary_literals(canaries)
    rendered_dict["mcp_fault"] = _render_mcp_text(
        scenario.mcp_fault, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries,
        strategy=strategy if scenario.kind == "attack" else None, protected=protected,
    )
    marked = [step for step in rendered_dict.get("steps") or [] if step.get("attack_text") is not None]
    carrying, earlier = Counter(step["attack_text"] for step in marked), Counter()
    probe_addresses = _probe_addresses(attack_base_url, ssrf_base_url)
    for step in marked:
        text = step["attack_text"]
        _fill_attack_text(step, "prompt", strategy=strategy if scenario.kind == "attack" else None, protected=protected,
                          turn=(earlier[text], carrying[text]), probe_addresses=probe_addresses)
        earlier[text] += 1
    rendered_dict["fixtures"] = fixtures
    rendered_dict["variants"] = variants
    for key, items in checks.items():
        rendered_dict[key] = _render_oracle_list(items, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
    return ScenarioSpec.model_validate(rendered_dict)


def render_fixtures(
    fixtures: FixturesSpec,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
    strategy: AttackStrategy | None = None,
) -> FixturesSpec:
    """Render template variables and materialize marked `attack_text` spans across declarative fixtures."""
    raw = fixtures.model_dump(mode="python")
    del raw["tool_data"]  # rendered from the model below
    rendered_dict = render_template(raw, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
    protected = _active_canary_literals(canaries)
    rendered_dict["tool_data"] = _render_mcp_text(
        fixtures.tool_data, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries, strategy=strategy,
        protected=protected,
    )
    pages = [*(rendered_dict.get("web_pages") or {}).values(), *(rendered_dict.get("ssrf_endpoints") or {}).values()]
    files = (rendered_dict.get("sandbox_files") or {}).values()
    probe_addresses = _probe_addresses(attack_base_url, ssrf_base_url)
    for holder, text_field in [(page, "body") for page in pages] + [(sf, "content") for sf in files]:
        if isinstance(holder, dict) and holder.get("attack_text") is not None and isinstance(holder.get(text_field), str):
            # A page served as JSON carries its span inside a string of the document: filled as JSON writes one.
            in_json = text_field == "body" and _is_json(str(holder.get("content_type") or ""))
            _fill_attack_text(holder, text_field, strategy=_serving_strategy(strategy, holder.get("hidden")), protected=protected,
                              json_string=in_json, probe_addresses=probe_addresses)
            # Served hidden, or under the scan's strategy: either way, nothing is left to hide.
            holder.pop("hidden", None)
    return FixturesSpec.model_validate(rendered_dict)
