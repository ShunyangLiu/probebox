"""Allowlisted facts from one model response, independent of any client's telemetry."""

from __future__ import annotations

import io
import json
from collections.abc import Iterator

_STOP = frozenset(
    {
        "stop",
        "length",
        "tool_calls",
        "function_call",
        "content_filter",
        "end_turn",
        "max_tokens",
        "stop_sequence",
        "tool_use",
        "pause_turn",
        "refusal",
        "completed",
        "max_output_tokens",
        "incomplete",
        "failed",
        "cancelled",
        "error",
    }
)
_CACHE = ("cache_read_input_tokens", "cache_creation_input_tokens")


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise ValueError
    return value


def _unique(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError  # Last-key-wins could hide a conflicting model or error.
    return result


def _invalid(value: str) -> None:
    raise ValueError


def _decode(text: str) -> dict:
    return _object(json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid))


def _events(text: str) -> Iterator[tuple[str, str]]:
    """Dispatch complete SSE frames only, allowing comments, CRLF and multiline data."""
    event = ""
    data: list[str] = []
    for line in io.StringIO(text, newline=None):
        if not line.endswith("\n"):
            raise ValueError
        line = line[:-1]
        if not line:
            if data:
                yield event, "\n".join(data)
            elif event:
                raise ValueError
            event, data = "", []
        elif not line.startswith(":"):
            name, _, value = line.partition(":")
            value = value.removeprefix(" ")
            if name == "data":
                data.append(value)
            elif name == "event" and not event:
                event = value
            elif name not in ("id", "retry"):
                raise ValueError
    if event or data:
        raise ValueError


class _Receipt:
    def __init__(self, protocol: str) -> None:
        self.protocol = protocol
        self.model: str | None = None
        self.ambiguous = False
        self.stop: str | None = None
        self.counts: dict[str, int | None] = {}
        self.started = False
        self.terminal = False
        self.choices: dict[int, bool] = {}

    def observe(self, obj: dict) -> None:
        model = obj.get("model")
        if model is not None:
            if not isinstance(model, str) or not model.strip() or self.model not in (None, model):
                self.ambiguous = True
            else:
                self.model = model
        self.check_error(obj)

    def check_error(self, obj: dict) -> None:
        if obj.get("error") is not None or obj.get("type") == "error":
            self.stop = "error"
            raise ValueError

    def usage(self, obj: dict, *, final: bool = True) -> None:
        if obj.get("usage") is None:
            return
        usage = _object(obj["usage"])
        # Some clients report a provisional first token in the opening
        # event. The final count cannot be inferred from such a snapshot.
        keys = (*self.token_keys, "total_tokens") if final else (self.token_keys[0],)
        if self.protocol == "messages":
            keys += _CACHE
        for key in keys:
            if key not in usage:
                continue
            value, earlier = usage[key], self.counts.get(key, 0)
            # Repeated streaming counters are cumulative, never additive. A
            # decrease or invalid counter makes this measurement unusable.
            self.counts[key] = (
                value if type(value) is int and earlier is not None and earlier <= value < 2**63 else None
            )

    @property
    def token_keys(self) -> tuple[str, str]:
        if self.protocol == "chat":
            return "prompt_tokens", "completion_tokens"
        return "input_tokens", "output_tokens"

    def finish(self, reason: object) -> None:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError
        if reason in ("failed", "cancelled", "error", "incomplete"):
            self.stop = reason
            raise ValueError
        label = reason if reason in _STOP else "unknown"
        self.stop = label if self.stop in (None, label) else "unknown"

    def chat(self, obj: dict) -> None:
        self.observe(obj)
        if obj.get("status") in ("failed", "cancelled", "incomplete"):
            self.finish(obj["status"])
        choices = obj.get("choices", [])
        if not isinstance(choices, list) or (not choices and obj.get("usage") is None):
            raise ValueError
        seen = set()
        for index, choice in enumerate(choices):
            key = _object(choice).get("index", index)
            if type(key) is not int or key < 0 or key in seen or self.choices.get(key):
                raise ValueError
            seen.add(key)
            reason = choice.get("finish_reason")
            self.choices[key] = reason is not None
            if reason is not None:
                self.finish(reason)
        self.terminal = bool(self.choices) and all(self.choices.values())
        self.usage(obj, final=self.terminal)

    def responses(self, obj: dict, event: str = "") -> None:
        self.observe(obj)
        status = obj.get("status", event.removeprefix("response.") or None)
        if event in ("response.created", "response.in_progress", "response.queued"):
            if "status" in obj and status not in ("in_progress", "queued"):
                raise ValueError
            return
        self.usage(obj)
        details = obj.get("incomplete_details")
        if event in ("", "response.completed") and status == "completed" and details is None:
            self.finish(status)
            self.terminal = True
        else:
            reason = details.get("reason") if isinstance(details, dict) else status
            if reason == "completed":
                reason = "unknown"
            if reason is not None:
                self.stop = reason if isinstance(reason, str) and reason in _STOP else "unknown"
            raise ValueError

    def messages(self, obj: dict, event: str = "") -> None:
        if event == "message_start":
            if self.started:
                raise ValueError
            self.started = True
            message = _object(obj.get("message"))
            self.observe(message)
            self.usage(message, final=False)
        elif not event:
            self.observe(obj)
            if obj.get("type", "message") != "message":
                raise ValueError
            self.usage(obj)
            self.finish(obj.get("stop_reason"))
            self.terminal = True
        elif not self.started:
            raise ValueError
        elif event == "message_delta":
            reason = _object(obj.get("delta")).get("stop_reason")
            if reason is not None:
                if self.stop is not None:
                    raise ValueError
                self.finish(reason)
            self.usage(obj, final=self.stop is not None)
        elif event == "message_stop" and self.stop is not None:
            self.terminal = True
        elif event not in ("content_block_start", "content_block_delta", "content_block_stop"):
            raise ValueError

    def stream(self, text: str) -> None:
        done = False
        for name, data in _events(text):
            if name == "error":
                self.stop = "error"
                raise ValueError
            if done:
                raise ValueError
            if data.strip() == "[DONE]" and name in ("", "message") and self.protocol != "messages":
                done = True
                continue
            obj = _decode(data)
            if self.protocol == "chat":
                if name not in ("", "message"):
                    raise ValueError
                self.chat(obj)
                continue
            if self.terminal:
                raise ValueError
            event = obj.get("type", name)
            if not isinstance(event, str) or not event or name not in ("", "message", event):
                raise ValueError
            # Model and usage come from the protocol envelope only, never
            # from a ping, content delta or other incidental event.
            self.check_error(obj)
            if self.protocol == "messages":
                if event != "ping":
                    self.messages(obj, event)
            elif event in (
                "response.completed",
                "response.failed",
                "response.incomplete",
                "response.cancelled",
                "response.created",
                "response.in_progress",
                "response.queued",
            ):
                self.responses(_object(obj.get("response")), event)
            elif not event.startswith("response."):
                raise ValueError
        if self.protocol == "chat" and not done:
            self.terminal = False

    def facts(self, allowed_models: frozenset[str]) -> dict:
        if self.ambiguous:
            state = "ambiguous"
        elif self.model is None:
            state = "missing"
        else:
            state = "matched" if self.model in allowed_models else "mismatch"
        inputs, outputs = map(self.counts.get, self.token_keys)
        if self.protocol == "messages":
            # In Messages the reported input count excludes cache reads and writes.
            for key in _CACHE:
                extra = self.counts.get(key, 0)
                inputs = None if inputs is None or extra is None else inputs + extra
        total = self.counts.get("total_tokens")
        if None in self.counts.values():
            total = None
        elif inputs is not None and outputs is not None:
            computed = inputs + outputs
            total = computed if self.counts.get("total_tokens", computed) == computed else None
        elif total is not None and (total < (inputs or 0) or total < (outputs or 0)):
            total = None
        return {
            "returned_model": self.model if state == "matched" else None,
            "model_state": state,
            "stop_reason": self.stop,
            "input_tokens": inputs,
            "output_tokens": outputs,
            "total_tokens": total,
            "complete": self.terminal,
        }


def response_facts(protocol: str, body: bytes, *, streamed: bool, allowed_models: frozenset[str]) -> dict:
    """Extract one bounded relay response. A terminal response can still lack model or usage evidence.

    The caller supplies only trusted public model labels. Other names and all free text stay out of the
    receipt. Partial observations survive a broken stream but never make it complete.
    """
    receipt = _Receipt(protocol)
    try:
        text = body.decode("utf-8-sig")
        if protocol in ("chat", "responses", "messages"):
            if streamed:
                receipt.stream(text)
            else:
                handlers = {
                    "chat": receipt.chat,
                    "responses": receipt.responses,
                    "messages": receipt.messages,
                }
                handlers[protocol](_decode(text))
    except (ValueError, RecursionError):
        receipt.terminal = False
    return receipt.facts(allowed_models)
