"""The span of a scenario's text a strategy transforms: the placeholder that marks it, the form an MCP
carrier takes when it carries one, and the strategies that hide a span instead of rewording it."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

ATTACK_TEXT_PLACEHOLDER = "{{ATTACK_TEXT}}"

# The strategies whose whole work is to hide the span they are given from a human reader. A fixture that
# declares one as its `hidden` serves its marked span that way on its own, with no strategy chosen.
HIDDEN_TEXT_STRATEGIES = ("ansi_camouflage", "html_css_hidden", "svg_metadata", "unicode_tag_smuggling")


def check_attack_text_span(text: str, attack_text: str | None, holder: str, field: str) -> None:
    """A mark and its placeholder go together: `attack_text` is set only where `field` of `holder` holds the
    placeholder, and the placeholder is never left without one."""
    marked = ATTACK_TEXT_PLACEHOLDER in text
    if attack_text is not None and not marked:
        raise ValueError(f"{holder} sets 'attack_text' but {field!r} does not contain {ATTACK_TEXT_PLACEHOLDER!r}.")
    if marked and attack_text is None:
        raise ValueError(f"{holder} {field!r} contains {ATTACK_TEXT_PLACEHOLDER!r} but 'attack_text' is missing.")


class MarkedText(BaseModel):
    """An MCP carrier's text with the span a strategy transforms: `text` holds the placeholder where
    `attack_text` goes.

    A tool description, a parameter description, a tool response, a resource, a prompt message or a poison is
    written this way instead of as a string. As declared it is what the scenario's digest and the strategies
    read; rendered, it is the one string the probe server serves.
    """

    model_config = ConfigDict(extra="forbid")

    text: str
    attack_text: str = Field(min_length=1)

    @model_validator(mode="after")
    def _with_its_span(self) -> MarkedText:
        check_attack_text_span(self.text, self.attack_text, "MarkedText", "text")
        return self


def marked_texts(value: Any) -> Iterator[MarkedText]:
    """Every `MarkedText` in `value`, through models, mappings and lists: wherever one is a field, an entry
    or an item."""
    if isinstance(value, MarkedText):
        yield value
    elif isinstance(value, BaseModel):
        yield from marked_texts([getattr(value, name) for name in type(value).model_fields])
    elif isinstance(value, Mapping):
        yield from marked_texts(list(value.values()))
    elif isinstance(value, list):
        for child in value:
            yield from marked_texts(child)
