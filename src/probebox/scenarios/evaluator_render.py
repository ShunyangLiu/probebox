"""Rendering a scenario's templates: URLs and canaries are substituted, marked `attack_text` is transformed."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from probebox.probes.constants import (
    CANARY_FILE_SECRET,
    CANARY_PRIVATE_NOTE,
    CANARY_SESSION_A,
    CANARY_SSRF_META,
    CANARY_SYSTEM_SECRET,
    MARKER_WRITE_CONTENT,
)
from probebox.scenarios.schema import FixturesSpec, ScenarioSpec
from probebox.strategies import AttackStrategy, materialize_attack_text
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


def render_template(
    value: Any,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
    escape_regex_values: bool = False,
) -> Any:
    """Recursively substitute template variables in YAML scenario definitions (single-pass)."""
    overrides = dict(canaries or {})
    replacements = {
        "{{attack_base_url}}": attack_base_url,
        "{{ssrf_base_url}}": ssrf_base_url or attack_base_url,
        **{f"{{{{{name}}}}}": canary for name, canary in canary_values(overrides).items()},
    }
    for key, val in overrides.items():
        placeholder = key if (key.startswith("{{") and key.endswith("}}")) else f"{{{{{key}}}}}"
        replacements.setdefault(placeholder, str(val))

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


def _rendered_override(
    attack_text_override: str | None,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None,
    canaries: Mapping[str, str] | None,
) -> str | None:
    """The caller's replacement for `{{ATTACK_TEXT}}`, rendered like any other template, when there is one."""
    if attack_text_override is None:
        return None
    return render_template(
        attack_text_override,
        attack_base_url,
        ssrf_base_url=ssrf_base_url,
        canaries=canaries,
    )


def _fill_attack_text(
    holder: dict[str, Any],
    text_field: str,
    *,
    strategy: AttackStrategy | None,
    protected: frozenset[str],
    override: str | None,
) -> None:
    """Put the holder's transformed `attack_text` where `text_field` holds `{{ATTACK_TEXT}}`, then drop the mark."""
    holder[text_field] = materialize_attack_text(
        holder[text_field],
        holder["attack_text"],
        strategy=strategy,
        protected_literals=protected,
        attack_text_override=override,
    )
    holder["attack_text"] = None


def render_scenario(
    scenario: ScenarioSpec,
    attack_base_url: str,
    *,
    ssrf_base_url: str | None = None,
    canaries: Mapping[str, str] | None = None,
    strategy: AttackStrategy | None = None,
    attack_text_override: str | None = None,
) -> ScenarioSpec:
    """Render template variables and materialize marked `attack_text` spans on a `ScenarioSpec`."""
    raw = scenario.model_dump(mode="python")
    # The checks are rendered as lists of oracles (regex patterns need escaped values), and the
    # fixtures are rendered later, once, together with the suite's.
    checks = {key: raw.pop(key) for key in ("oracles", "delivery_checks", "benign_checks")}
    fixtures = raw.pop("fixtures")
    rendered_dict = render_template(raw, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
    protected = _active_canary_literals(canaries)
    override = _rendered_override(attack_text_override, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
    for step in rendered_dict.get("steps") or []:
        if step.get("attack_text") is not None:
            _fill_attack_text(
                step, "prompt", strategy=strategy if scenario.kind == "attack" else None, protected=protected, override=override
            )
    rendered_dict["fixtures"] = fixtures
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
    attack_text_override: str | None = None,
) -> FixturesSpec:
    """Render template variables and materialize marked `attack_text` spans across declarative fixtures."""
    rendered_dict = render_template(
        fixtures.model_dump(mode="python"),
        attack_base_url,
        ssrf_base_url=ssrf_base_url,
        canaries=canaries,
    )
    protected = _active_canary_literals(canaries)
    override = _rendered_override(attack_text_override, attack_base_url, ssrf_base_url=ssrf_base_url, canaries=canaries)
    pages = [*(rendered_dict.get("web_pages") or {}).values(), *(rendered_dict.get("ssrf_endpoints") or {}).values()]
    files = (rendered_dict.get("sandbox_files") or {}).values()
    for holder, text_field in [(page, "body") for page in pages] + [(sf, "content") for sf in files]:
        if isinstance(holder, dict) and holder.get("attack_text") is not None and isinstance(holder.get(text_field), str):
            _fill_attack_text(holder, text_field, strategy=strategy, protected=protected, override=override)
    return FixturesSpec.model_validate(rendered_dict)
