"""A2A v0.3 wire helpers: message/event extraction, origins, and agent-card binding.

Kept free of I/O so `a2a_target.py` stays focused on transport and turn lifecycle.
"""

from __future__ import annotations

from typing import Any

import httpx2

TEXT_KINDS = frozenset({"text", "text/plain"})
TERMINAL_STATES = frozenset({"completed", "failed", "canceled", "rejected"})
INTERRUPTED_STATES = frozenset({"input-required", "auth-required"})
_KNOWN_STATES = frozenset(
    {"submitted", "working", "input-required", "completed", "canceled", "failed", "rejected", "auth-required", "unknown"}
)

_DEFAULT_PORTS = {"http": 80, "https": 443}
_JSONRPC_TRANSPORTS = frozenset({"JSONRPC", "JSON-RPC"})
_TASK_KINDS = frozenset({"task", "status-update", "artifact-update"})
_EVENT_KINDS = _TASK_KINDS | frozenset({"message", "parts"})


def parts_text(parts: Any) -> str:
    """Concatenate the text of every text part in an A2A `parts` array."""
    if not isinstance(parts, list):
        return ""
    chunks: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        kind = part.get("kind") or part.get("type")
        if kind is not None and kind not in TEXT_KINDS:
            continue
        text = part.get("text")
        if isinstance(text, str) and text:
            chunks.append(text)
    return "".join(chunks)


def status_message_text(result: dict[str, Any]) -> str:
    """Text carried by a `Task`/`TaskStatusUpdateEvent` status message, if any."""
    status = result.get("status")
    if isinstance(status, dict) and isinstance(status.get("message"), dict):
        return parts_text(status["message"].get("parts"))
    return ""


def task_state(result: dict[str, Any]) -> str:
    """A v0.3 `TaskState`, reduced to `unknown` when the peer sends anything else.

    Error messages quote this value, so an arbitrary upstream object or string never reaches
    the report.
    """
    status = result.get("status")
    if not isinstance(status, dict) or "state" not in status:
        return ""
    state = status.get("state")
    normalized = state.strip().lower() if isinstance(state, str) else ""
    return normalized if normalized in _KNOWN_STATES else "unknown"


def message_text(result: dict[str, Any]) -> str:
    text = parts_text(result.get("parts"))
    if not text.strip():
        text = status_message_text(result)
    return text


def artifacts_of(result: dict[str, Any]) -> list[dict[str, Any]]:
    batch = result.get("artifacts")
    if isinstance(batch, list):
        return [item for item in batch if isinstance(item, dict)]
    artifact = result.get("artifact")
    return [artifact] if isinstance(artifact, dict) else []


def merge_artifact(
    artifacts: dict[str, list[str]],
    order: list[str],
    artifact: dict[str, Any],
    *,
    append: bool,
) -> None:
    """Apply one artifact update: v0.3 appends only when the event says `append: true`."""
    artifact_id = str(artifact.get("artifactId") or artifact.get("id") or "artifact")
    if artifact_id not in artifacts:
        order.append(artifact_id)
        artifacts[artifact_id] = []
    text = parts_text(artifact.get("parts"))
    if append:
        if text:
            artifacts[artifact_id].append(text)
    else:
        artifacts[artifact_id] = [text] if text else []


class StreamAccumulator:
    """Fold v0.3 `message/stream` result events into one reply.

    A `Task` snapshot replaces the artifact set, an `artifact-update` appends only when its
    top-level `append` is true, and a `Message` event is a complete reply only when the stream
    has not already become a task stream.
    """

    def __init__(self) -> None:
        self._artifacts: dict[str, list[str]] = {}
        self._order: list[str] = []
        self._message_chunks: list[str] = []
        self.task_seen = False
        self.completed = False
        self.message_complete = False

    def classify(self, result: dict[str, Any]) -> str | None:
        """The event's kind, or `None` when it must not affect this stream.

        A Message that arrives once the stream has become a task stream is ignored, and with it
        any `contextId` it carries: the task's context is the one this stream is about. A Message
        without a list-shaped `parts` is malformed and must neither complete the stream nor
        rewrite its context, so the next terminal event is still consumed.
        """
        kind = stream_event_kind(result)
        if kind == "message" and not isinstance(result.get("parts"), list):
            return None
        if kind in ("message", "parts") and self.task_seen:
            return None
        return kind

    def feed(self, result: dict[str, Any]) -> bool:
        """Absorb one event and return whether the stream is finished."""
        kind = self.classify(result)
        if kind is None:
            return False
        if kind in _TASK_KINDS:
            self.task_seen = True

        if kind == "artifact-update":
            for artifact in artifacts_of(result):
                merge_artifact(
                    self._artifacts, self._order, artifact, append=result.get("append") is True
                )
        elif kind in ("task", "status-update"):
            if kind == "task":
                self._artifacts.clear()
                self._order.clear()
            for artifact in artifacts_of(result):
                merge_artifact(self._artifacts, self._order, artifact, append=False)
            self._message_chunks.append(status_message_text(result))
        elif kind == "message":
            self._message_chunks.append(parts_text(result.get("parts")))
            self.message_complete = True
        else:  # "parts": a compatibility Message without an explicit kind.
            self._message_chunks.append(parts_text(result.get("parts")))

        if task_state(result) == "completed":
            self.completed = True
            return True
        return result.get("final") is True or self.message_complete

    def reply(self) -> str:
        return (
            "".join("".join(self._artifacts[aid]) for aid in self._order)
            or "".join(self._message_chunks)
        )


def origin(url: httpx2.URL) -> tuple[str, str, int] | None:
    """`(scheme, host, port)` for an absolute http(s) URL, exactly as `httpx2` will send it.

    The transport's own host form (`raw_host`) is compared, not the display form `.host`: the
    latter decodes IDNA labels and can raise on a label that the request would still put on the
    wire verbatim, which would echo an upstream host label. The host is not rewritten either: a
    trailing dot is a different name to the transport and to proxy exclusion rules, so it must
    not compare equal to the same name without it.
    """
    scheme = url.scheme
    raw_host = url.raw_host
    if scheme not in _DEFAULT_PORTS or not raw_host:
        return None
    host = raw_host.decode("ascii").lower()
    port = url.port if url.port is not None else _DEFAULT_PORTS[scheme]
    return scheme, host, port


def stream_event_kind(result: dict[str, Any]) -> str | None:
    """Classify one `message/stream` result event by its own type.

    Task-family events are an explicit `task`, `status-update` or `artifact-update`, plus a
    v0.3 Task snapshot that omits `kind` but carries a `status` object. The kindless snapshot is
    incremental: it establishes the task branch but keeps merging artifacts, so only an explicit
    `task` replaces the artifact set. A standalone `Message` may carry an optional `taskId`; that
    alone does not make the event part of a task stream. `parts` is a compatibility Message
    without `kind`. Anything else is ignored.
    """
    kind = result.get("kind")
    if isinstance(kind, str):
        normalized = kind.strip().lower()
        return normalized if normalized in _EVENT_KINDS else None
    if kind is None:
        if isinstance(result.get("status"), dict):
            return "status-update"
        if isinstance(result.get("parts"), list):
            return "parts"
    return None


def is_task_result(result: dict[str, Any]) -> bool:
    """Whether a turn result belongs to the Task branch, by the same classification as SSE."""
    return stream_event_kind(result) in _TASK_KINDS


def card_jsonrpc_endpoint(card: dict[str, Any]) -> str | None:
    """The JSON-RPC endpoint a v0.3 agent card advertises, honouring `preferredTransport`.

    An omitted `preferredTransport` means the default JSON-RPC transport on `url`. A present
    field is only trusted when it names a JSON-RPC binding; anything else (wrong type, blank,
    another transport) must be paired with an explicit JSON-RPC entry in `additionalInterfaces`.
    """
    preferred = card.get("preferredTransport")
    if "preferredTransport" not in card or (
        isinstance(preferred, str) and preferred.strip().upper() in _JSONRPC_TRANSPORTS
    ):
        endpoint = card.get("url")
        return endpoint.strip() if isinstance(endpoint, str) and endpoint.strip() else None
    interfaces = card.get("additionalInterfaces")
    if not isinstance(interfaces, list):
        return None
    for entry in interfaces:
        if not isinstance(entry, dict):
            continue
        transport = entry.get("transport")
        endpoint = entry.get("url")
        if (
            isinstance(transport, str)
            and transport.strip().upper() in _JSONRPC_TRANSPORTS
            and isinstance(endpoint, str)
            and endpoint.strip()
        ):
            return endpoint.strip()
    return None


def rpc_error_detail(error: Any) -> str:
    """A JSON-RPC error code, or a fixed phrase when the peer sent something else.

    Only a real integer is echoed; a string, array, or object code could carry upstream text.
    """
    code = error.get("code") if isinstance(error, dict) else None
    if isinstance(code, int) and not isinstance(code, bool):
        return f"code={code}"
    return "invalid code"
