"""What both sides of the MCP proxy runtime share: one request's attribution, and its audit id."""

from __future__ import annotations

import uuid
from typing import Any, NamedTuple


def new_request_id() -> str:
    """A fresh, unguessable id correlating one downstream request across its audit events."""
    return f"req_{uuid.uuid4().hex[:10]}"


class Request(NamedTuple):
    """Where a downstream request came from, and the run / target / attempt / scenario it belongs to."""

    pool_key: tuple[str, str]
    ctx: dict[str, Any]
