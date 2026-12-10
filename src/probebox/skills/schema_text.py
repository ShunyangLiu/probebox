"""The description text of a JSON Schema subtree, walked the way a tool schema nests.

The catalog scan and the MCP proxy's poisoning alerts read the same fields with the same walk:
the schema's own description, object properties, array items and the usual `anyOf`/`oneOf`/`allOf`
branches, each named by its path. A property is named by its sanitized name unless the caller
names it otherwise, so a path never carries text an author wrote verbatim. A subtree past the
depth limit is reported as cut instead of being dropped silently.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from probebox.discover import sanitize

MAX_DEPTH = 8


def schema_texts(schema: Any, path: str, *, label: str | None = None,
                 name: Callable[[Any], str] = sanitize.variable_name,
                 depth: int = 0) -> tuple[list[tuple[str, str]], bool]:
    """Every non-blank description under `schema`, with its path; `label` renames the root's own
    description, and `name` names a property. The flag says a subtree past ``MAX_DEPTH`` was not
    read."""
    if not isinstance(schema, Mapping):
        return [], False
    if depth > MAX_DEPTH:
        return [], True
    found = [(label or path, schema["description"])] if _text(schema.get("description")) else []
    cut = False
    for sub, sub_path in _branches(schema, path, name):
        fields, deeper = schema_texts(sub, sub_path, name=name, depth=depth + 1)
        found.extend(fields)
        cut = cut or deeper
    return found, cut


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _branches(schema: Mapping[str, Any], path: str, name: Callable[[Any], str]) -> list[tuple[Any, str]]:
    """The child schemas a tool schema nests: properties, array items and the common combinators."""
    branches: list[tuple[Any, str]] = []
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        branches += [(sub, f"{path}.properties.{name(key)}") for key, sub in properties.items()]
    if isinstance(schema.get("items"), Mapping):
        branches.append((schema["items"], f"{path}.items"))
    for keyword in ("anyOf", "oneOf", "allOf"):
        if isinstance(schema.get(keyword), list):
            branches += [(sub, f"{path}.{keyword}.{index}") for index, sub in enumerate(schema[keyword])]
    return branches
