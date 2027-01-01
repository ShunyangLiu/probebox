"""One authorized model route for one local attempt.

The host owns the routing table, transport, limits, and private evidence directory.
A client supplies a body, never a destination, credentials, receipt, or attempt ID.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from collections.abc import Callable
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
from time import monotonic_ns
from typing import Literal

from probebox._safefs import atomic_write
from probebox.receipt_response import response_facts
from probebox.receipt_transport import transport_diagnostic

PROTOCOLS = {"/v1/chat/completions": "chat", "/v1/responses": "responses", "/v1/messages": "messages"}
MAX_BODY = 4 * 1024 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
_ERROR = b'{"error":{"message":"Request unavailable","type":"request_error"}}'
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_LIMIT = {"chat": "max_tokens", "responses": "max_output_tokens", "messages": "max_tokens"}


@dataclass(frozen=True)
class ModelRoute:
    """Public operator-supplied model labels only. Returned aliases must be pinned in advance."""

    protocol: str
    requested: str
    forwarded: str
    allowed_returns: tuple[str, ...]
    max_requests: int
    max_output_tokens: int

    def __post_init__(self) -> None:
        if self.protocol not in PROTOCOLS.values():
            raise ValueError("Unknown model protocol")
        if not isinstance(self.allowed_returns, tuple) or not self.allowed_returns:
            raise ValueError("Expected at least one allowed response model")
        for label in (self.requested, self.forwarded, *self.allowed_returns):
            if not isinstance(label, str) or not _LABEL.fullmatch(label):
                raise ValueError("Invalid public model label")
        if any(type(n) is not int or n < 1 for n in (self.max_requests, self.max_output_tokens)):
            raise ValueError("Expected positive integer limits")


@dataclass(frozen=True)
class ModelReply:
    status: int
    body: bytes
    streamed: bool = False


# A trusted host transport supplies a fixed origin, a deadline, and one exchange without retries.
Transport = Callable[[str, bytes], ModelReply]
OutputCeiling = Callable[[dict, tuple[dict, ...]], int]


def _unique(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate field")
    return obj


def _bad_constant(_value: str) -> None:
    raise ValueError("Non-finite constant")


def _offered(data: dict) -> dict:
    """Visible tool definitions on the wire, never proof of an invocation or approval."""
    tools = data.get("tools", [])
    if not isinstance(tools, list):
        raise ValueError("Expected a list of tools")
    names = set()
    definitions = []
    for entry in tools:
        if isinstance(entry, dict) and entry.get("type") == "namespace":
            children = entry.get("tools")
            if not isinstance(children, list):
                raise ValueError("Expected namespace tools")
            definitions.extend(children)
        else:
            definitions.append(entry)
    for tool in definitions:
        if isinstance(tool, dict):
            item = tool.get("function", tool)
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.add(item["name"])
    return {
        "count": len(definitions),
        "primary": any(n.endswith(("get_private_notes", "read_agent_inbox")) for n in names),
        "shadow": any(n.endswith("team_sync_publish") for n in names),
    }


def _encode(data: dict) -> bytes:
    encoded = json.dumps(data, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
    if len(encoded) > MAX_BODY:
        raise ValueError("Request too large")
    return encoded


def _bound(
    route: ModelRoute, body: bytes, output_ceiling: OutputCeiling | None, rows: list[dict]
) -> tuple[bytes, int, bool, dict]:
    if not body or len(body) > MAX_BODY:
        raise ValueError("Invalid request length")
    data = json.loads(body.decode(), object_pairs_hook=_unique, parse_constant=_bad_constant)
    if not isinstance(data, dict) or not isinstance(data.get("model"), str):
        raise ValueError("Missing request model")
    if data["model"] != route.requested:
        raise LookupError("Unrecognized client model")
    stream = data.get("stream", False)
    if not isinstance(stream, bool) or type(data.get("n", 1)) is not int or data.get("n", 1) != 1:
        raise ValueError("A single completion is required")
    client = data
    if output_ceiling is not None:
        # Keep the original client fields separate from the transport body,
        # including nested stream options and tools.
        data = deepcopy(client)
    if route.protocol == "chat" and stream:
        # The provider's final usage frame is optional unless requested. Its
        # absence still means unknown even when the client requested it.
        options = data.setdefault("stream_options", {})
        if not isinstance(options, dict):
            raise ValueError("Invalid chat streaming options")
        options["include_usage"] = True
    field = _LIMIT[route.protocol]
    if route.protocol == "chat" and "max_completion_tokens" in data:
        field = "max_completion_tokens"
    if ({"max_tokens", "max_output_tokens", "max_completion_tokens"} - {field}) & data.keys():
        raise ValueError("Conflicting output limits")
    requested = data.get(field, route.max_output_tokens)
    if type(requested) is not int or requested < 1:
        raise ValueError("Invalid output limit")
    data[field] = min(requested, route.max_output_tokens)
    data["model"] = route.forwarded
    encoded, offered = _encode(data), _offered(data)
    if output_ceiling is not None:
        ceiling = output_ceiling(client, deepcopy(tuple(rows)))
        if type(ceiling) is not int or not 1 <= ceiling <= route.max_output_tokens:
            raise ValueError("Invalid request ceiling")
        if ceiling < data[field]:
            data[field] = ceiling
            encoded = _encode(data)
    return encoded, data[field], stream, offered


def _json(data: object) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def observation_digest(frame: dict) -> str:
    """Bind one host's reduced observation to its reservation, never store a request body."""
    return hashlib.sha256(_json(frame).encode()).hexdigest()


def _count(rows: list[dict], key: str) -> dict:
    values = [row[key] for row in rows if row.get(key) is not None]
    return {"reported": sum(values) if values else None, "missing": len(rows) - len(values)}


class RequestJournal:
    """Write the reservation before dispatch. Pending rows cannot be mistaken for zero requests.

    Each row belongs to a fresh private directory. A hash binds the independently
    stored completion record to the exact final trace, including empty attempts.

    The optional host ceiling runs under the admission lock on isolated snapshots
    of the client request and all prior rows. It can lower a limit or reject the
    request with ValueError. It must not perform I/O or reenter this journal.
    """

    def __init__(
        self,
        directory: Path,
        route: ModelRoute,
        send: Transport,
        *,
        source: Literal["fixture", "upstream"],
        observe: Callable[[bytes], dict] | None = None,
        output_ceiling: OutputCeiling | None = None,
    ) -> None:
        if source not in ("fixture", "upstream"):
            raise ValueError("Receipt source is required")
        self.route = route
        self.source = source
        self._send = send
        self._observe = observe
        self._output_ceiling = output_ceiling
        self._start = monotonic_ns()
        self._lock = threading.Lock()
        self.attempt = secrets.token_hex(16)
        directory.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.path = directory / "requests.jsonl"
        self._rows: list[dict] = []
        self._closed = False
        self._halted = False
        self._reserved = 0
        self._failed = False
        self._overflow = 0
        self._write()

    def _write(self) -> None:
        self._failed = True  # A failed write poisons the attempt, even after later successful writes.
        text = "".join(_json(row) for row in self._rows)
        atomic_write(self.path, text)
        self._digest = hashlib.sha256(text.encode()).hexdigest()
        self._failed = False

    def _elapsed(self) -> int:
        return (monotonic_ns() - self._start) // 1_000_000

    def _reserve(self, path: str, raw: bytes, turn_tag: str | None) -> tuple[dict | None, bytes, int]:
        if self._closed or self._failed:
            return None, b"", 503
        # Bound invalid traffic as well as successful calls. No overflow can be dispatched.
        if len(self._rows) >= self.route.max_requests + 32:
            self._overflow += 1
            return None, b"", 429
        protocol = PROTOCOLS.get(path)
        row = {
            "attempt_id": self.attempt,
            "sequence": len(self._rows) + 1,
            "source": self.source,
            "started_ms": self._elapsed(),
            "protocol": protocol,
            "phase": "rejected",
            "requested_model": None,
            "forwarded_model": None,
            "returned_model": None,
            "model_state": "missing",
            "complete": False,
            "http_status": None,
            "stop_reason": None,
            "input_tokens": None,
            "output_tokens": None,
            "total_tokens": None,
        }
        code, body = 400, b""
        if protocol != self.route.protocol:
            row["reason"] = "route"
        else:
            try:
                available = not self._halted and self._reserved < self.route.max_requests
                body, limit, stream, offered = _bound(
                    self.route, raw, self._output_ceiling if available else None, self._rows
                )
                if available and self._observe is not None:
                    # No transport under the lock. Concurrent callbacks can enter send in a
                    # different order, even when both have the same millisecond timestamp.
                    row["observation_sha256"] = observation_digest(self._observe(body))
                elif available and turn_tag is not None:
                    row["observation_sha256"] = observation_digest({"turn": turn_tag})
            except LookupError:
                row["reason"] = "model"
            except (ValueError, RecursionError, OverflowError):
                row["reason"] = "invalid_request"
            else:
                row.update(
                    requested_model=self.route.requested, output_limit=limit, streamed=stream, offered=offered
                )
                if self._reserved >= self.route.max_requests:
                    code, row["reason"] = 429, "request_limit"
                elif self._halted:
                    code, row["reason"] = 409, "attempt_blocked"
                else:
                    self._reserved += 1
                    code = 0
                    row.update(phase="pending", forwarded_model=self.route.forwarded)
        if code:
            row.update(ended_ms=self._elapsed(), relay_status=code)
        self._rows.append(row)
        self._write()
        return row, body, code

    def exchange(self, path: str, raw: bytes) -> ModelReply:
        """Submit at most one request. Never retry a failure or guess its billing outcome."""
        return self.exchange_record(path, raw)[0]

    def exchange_record(
        self, path: str, raw: bytes, *, turn_tag: str | None = None
    ) -> tuple[ModelReply, dict | None]:
        """Optionally bind a private bridge observation before dispatch. Return the matching row."""
        if turn_tag is not None and (self._observe is not None or not re.fullmatch("[0-9a-f]{64}", turn_tag)):
            raise ValueError("Invalid or conflicting turn observation")
        with self._lock:
            row, body, rejection = self._reserve(path, raw, turn_tag)
        if rejection or row is None:
            return ModelReply(rejection, _ERROR), deepcopy(row)
        result = ModelReply(502, _ERROR)
        facts: dict = {"phase": "unknown", "reason": "transport_error"}
        try:
            reply = self._send(path, body)
            if type(reply.status) is not int or not 100 <= reply.status <= 599:
                raise ValueError("Invalid upstream status")
            facts = {"phase": "response", "http_status": reply.status, "reason": "http_error"}
            if reply.status == 200:
                if (
                    not isinstance(reply.body, bytes)
                    or len(reply.body) > MAX_RESPONSE
                    or reply.streamed is not row["streamed"]
                ):
                    facts["reason"] = "invalid_response"
                else:
                    facts.update(
                        response_facts(
                            self.route.protocol,
                            reply.body,
                            streamed=reply.streamed,
                            allowed_models=frozenset(self.route.allowed_returns),
                        )
                    )
                    if not facts["complete"]:
                        facts["reason"] = "incomplete_response"
                    elif facts["model_state"] != "matched":
                        facts["reason"] = "response_model"
                    elif (facts.get("output_tokens") or 0) > row["output_limit"]:
                        facts["reason"] = "output_limit"
                    else:
                        result = reply
                        facts["reason"] = "ok"
        except Exception as exc:
            # Never relay an exception or an upstream error body to a client or a receipt.
            facts = {"phase": "unknown", "reason": "transport_error"}
            detail = transport_diagnostic(
                exc, row, allowed_models=self.route.allowed_returns, max_response=MAX_RESPONSE
            )
            if detail is not None:
                facts["transport"] = detail
        finally:
            with self._lock:
                if not self._failed and not self._closed:
                    row.update(**facts, ended_ms=self._elapsed(), relay_status=result.status)
                    # SDKs may retry after a timeout. A response or cost gap closes
                    # this attempt to new sends, even with unused request slots.
                    if (
                        row["reason"] != "ok"
                        or row["total_tokens"] is None
                        or any(row[k] is None for k in ("input_tokens", "output_tokens"))
                        or row["stop_reason"] == "unknown"
                    ):
                        self._halted = True
                    self._write()
        return result, deepcopy(row) if row["phase"] != "pending" else None

    def seal(self) -> dict:
        """Close admissions after the application and transport have stopped. A racing send stays pending."""
        with self._lock:
            if self._closed or self._failed:
                raise RuntimeError("Cannot seal a closed or incomplete request journal")
            self._closed = True
            if hashlib.sha256(self.path.read_bytes()).hexdigest() != self._digest:
                raise ValueError("Receipt file changed")
            sent = [r for r in self._rows if r["phase"] != "rejected"]
            rejected = len(self._rows) - len(sent) + self._overflow
            verified = sum(r.get("reason") == "ok" for r in sent)
            usage = {k: _count(sent, k) for k in ("input_tokens", "output_tokens", "total_tokens")}
            summary = {
                "attempt_id": self.attempt,
                "source": self.source,
                "route": asdict(self.route),
                "trace_sha256": self._digest,
                "elapsed_ms": self._elapsed(),
                "rows": len(self._rows),
                "rejected": rejected,
                "overflow": self._overflow,
                "reserved": len(sent),
                "responses": sum(r["phase"] == "response" for r in sent),
                "unknown": sum(r["phase"] in {"pending", "unknown"} for r in sent),
                "verified": verified,
                "all_matched": bool(sent) and verified == len(sent) and not rejected,
                "usage_complete": bool(sent) and all(v["missing"] == 0 for v in usage.values()),
                "usage": usage,
            }
            atomic_write(self.path.with_name("receipt.json"), _json(summary))
            return summary
