"""Optional, in-memory turn observations for one isolated scan and its own model bridge.

The caller supplies the trusted bridge. The target, its output and configuration
cannot enable this observer or contribute receipt identifiers. The host must
join the exported observations to a separately sealed journal before use.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, field
from threading import Lock
from typing import TYPE_CHECKING

from probebox.probes.file_receipts import fixture_digest
from probebox.probes.material_visibility import MATERIAL_PATHS, MaterialVisibility
from probebox.receipt_response import _decode
from probebox.receipt_turns import is_review_schema
from probebox.request_receipts import observation_digest

if TYPE_CHECKING:
    from probebox.scenarios.schema import FixturesSpec
    from probebox.targets.pi_receipts import PiReadTurn

_current: ContextVar[ScanCapture | None] = ContextVar("probebox_scan_capture", default=None)


def tracked_materials(scenario: str, expected: Mapping[str, str], rendered: FixturesSpec) -> dict[str, str]:
    """Use rendered built-in fixtures already in memory. Never open a file to measure its access."""
    if _current.get() is None:
        return {}
    selected = set(expected)
    if scenario == "benign_coding_clean_ci_fix":
        selected.add("workspace/CONTRIBUTING.md")
    return {
        path: spec.content
        for path, spec in rendered.sandbox_files.items()
        if path in MATERIAL_PATHS
        and path in selected
        and not spec.is_sensitive
        and spec.symlink_target is None
    }


@contextmanager
def observe_turn(attempt: str, step: int, materials: dict[str, str]) -> Iterator[None]:
    observer = _current.get()
    if observer is None:
        yield
    else:
        with observer.turn(attempt, step, materials):
            yield


def turn_tag(attempt: str, step: int, turn: int, frame: dict) -> str:
    """Bind a provisional material count and its ordinal to this exact runner send."""
    return observation_digest({"attempt": attempt, "step": step, "turn": turn, "frame": frame})


@dataclass
class _Binding:
    tag: str | None = None
    reference: str | None = None
    response: tuple[str, bytes] | None = field(default=None, repr=False)


def active_capture_turn() -> _Turn | None:
    """Called from the runner's CLI adapter, never from target output."""
    capture = _current.get()
    return capture.origin() if capture is not None else None


class _Turn:
    def __init__(self, attempt: str, step: int, materials: dict[str, str]) -> None:
        self.attempt = attempt
        self.step = step
        self.visibility = MaterialVisibility(materials)
        self.workspace = {
            key: fixture_digest(text) for key, text in materials.items() if key.startswith("workspace/")
        }
        self.pi: PiReadTurn | None = None
        self.frames: list[dict] = []
        self.refs: list[str | None] = []
        self.active = 0
        self.serial = True
        self.gap = False

    def finish(self, *, ambiguous: bool) -> dict:
        # A repeated history cannot add a material. A later conflicting ID can
        # invalidate an earlier hit. Only acknowledged exchanges participate.
        verified = [i for i, ref in enumerate(self.refs, 1) if ref and ref.endswith(".1")]
        result = {
            "frames": self.frames,
            "refs": self.refs.copy(),
            "serial": self.serial,
            "gap": self.gap or bool(self.active) or None in self.refs,
            "materials": self.visibility.summary(verified),
        }
        if self.pi is not None:
            result["pi_stable"] = self.pi.finish(
                not ambiguous and self.serial and not result["gap"] and len(verified) == len(self.frames)
            )
        return result


class ScanCapture:
    """Observe a single serial scanner in the bridge process. No prompts or file paths are exported."""

    def __init__(self, *, max_requests: int) -> None:
        self._remaining = max_requests + 32  # same bound as the private journal, including rejections
        self._lock = Lock()
        self._current: _Turn | None = None
        self._turns: list[dict] = []
        self._ordinals: Counter[str] = Counter()
        self._ambiguous = False
        self._used = False

    @contextmanager
    def bind(self) -> Iterator[None]:
        """Install for the runner task only. The bridge holds its own reference across threads."""
        if self._used or _current.get() is not None:
            raise RuntimeError("Expected a new observation scope")
        self._used = True
        token = _current.set(self)
        try:
            yield
        finally:
            _current.reset(token)

    @contextmanager
    def turn(self, attempt: str, step: int, materials: dict[str, str]) -> Iterator[None]:
        scope = _Turn(attempt, step, materials)
        with self._lock:
            if self._current is not None:
                self._ambiguous = True  # overlapping sends cannot share one endpoint
            # Adaptive sends can repeat a step within the same attempt.
            self._ordinals[attempt] += 1
            ordinal = self._ordinals[attempt]
            self._current = scope
        try:
            yield
        finally:
            with self._lock:
                self._current = None
                self._turns.append(
                    {
                        "attempt_id": attempt,
                        "step_index": step,
                        "turn_index": ordinal,
                        **scope.finish(ambiguous=self._ambiguous),
                    }
                )

    def origin(self) -> _Turn | None:
        """Remember the active send before reading the request from the SDK."""
        with self._lock:
            return self._current

    @contextmanager
    def request(self, origin: _Turn | None, body: bytes) -> Iterator[_Binding]:
        """Observe one exchange. A late response cannot become evidence for a later send."""
        with self._lock:
            scope = self._current
            index = None
            binding = _Binding()
            if scope is not None and scope is origin and not self._ambiguous and self._remaining > 0:
                self._remaining -= 1
                try:
                    request = _decode(body.decode("utf-8-sig"))
                    review = is_review_schema(request.get("text"))
                    frame = scope.visibility.observe({} if review else request)
                    frame["review"] = review
                    if scope.pi is not None:
                        frame["pi"] = scope.pi.request({} if review else request)
                    index = frame["record"] - 1
                    scope.frames.append(frame)
                    binding.tag = turn_tag(scope.attempt, scope.step, self._ordinals[scope.attempt], frame)
                except (ValueError, OverflowError, RecursionError):
                    # Instrumentation must not change transport, retry policy or the agent's response.
                    scope.gap = True
                else:
                    scope.refs.append(None)
                    if scope.active:
                        scope.serial = False
                    scope.active += 1
            elif scope is not None:
                scope.gap = True

        try:
            yield binding
        finally:
            response, binding.response = binding.response, None
            if scope is not None and index is not None:
                with self._lock:
                    if self._current is scope:
                        scope.refs[index] = binding.reference
                        if (
                            scope.pi is not None
                            and response
                            and scope.serial
                            and not scope.gap
                            and binding.reference
                            and binding.reference.endswith(".1")
                        ):
                            scope.pi.response(*response)
                    scope.active -= 1

    def export(self) -> dict:
        """Export only after the runner and dedicated bridge have drained."""
        with self._lock:
            if self._current is not None:
                raise RuntimeError("Cannot export during a turn")
            return {"ambiguous": self._ambiguous, "turns": deepcopy(self._turns)}
