"""Deadline-bound binary pipes for the isolated Skill agent."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from contextlib import suppress
from typing import Any

MAX_CONTROL_MESSAGE = 262_144
_THREAD_EXIT_TIMEOUT = 2.0
_DEADLINE = "dynamic control pipe deadline exceeded"


class _ControlChannel:
    """Read and write on separate threads. Reap Docker before closing the channel."""

    def __init__(self, process: subprocess.Popen, deadline: float):
        assert process.stdin is not None and process.stdout is not None
        self._stdin, self._stdout = process.stdin, process.stdout
        self._deadline = deadline
        self._lines: queue.Queue[bytes | Exception | None] = queue.Queue(maxsize=16)
        self._requests: queue.Queue[bytes | None] = queue.Queue()
        self._written: queue.Queue[Exception | None] = queue.Queue()
        self._closed = threading.Event()
        self._reader = threading.Thread(target=self._read, name="probebox-skill-agent-out", daemon=True)
        self._writer = threading.Thread(target=self._write, name="probebox-skill-agent-in", daemon=True)
        self._reader.start()
        self._writer.start()

    def _offer(self, item: bytes | Exception | None) -> None:
        while not self._closed.is_set():
            try:
                self._lines.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def _read(self) -> None:
        with self._stdout:
            try:
                while not self._closed.is_set():
                    line = self._stdout.readline(MAX_CONTROL_MESSAGE)
                    if line.endswith(b"\n"):
                        self._offer(line[:-1])
                    else:
                        if len(line) == MAX_CONTROL_MESSAGE:
                            raise ValueError("agent protocol line byte limit exceeded")
                        self._offer(None)
                        return
            except (OSError, ValueError) as error:
                self._offer(error)

    def _write(self) -> None:
        try:
            with self._stdin:
                while (message := self._requests.get()) is not None:
                    self._stdin.write(message)
                    self._stdin.flush()
                    self._written.put(None)
        except OSError as error:
            self._written.put(error)

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(_DEADLINE)
        return remaining

    def receive(self) -> str:
        try:
            item = self._lines.get(timeout=self._remaining())
        except queue.Empty:
            raise TimeoutError(_DEADLINE) from None
        if item is None:
            raise ValueError("isolated agent exited without a completion record")
        if isinstance(item, Exception):
            raise item
        return item.decode("utf-8")

    def send(self, value: dict[str, Any]) -> None:
        message = (json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(message) > MAX_CONTROL_MESSAGE:
            raise ValueError("control message byte limit exceeded")
        remaining = self._remaining()
        self._requests.put(message)
        try:
            error = self._written.get(timeout=remaining)
        except queue.Empty:
            raise TimeoutError(_DEADLINE) from None
        if error is not None:
            raise error

    def finish_input(self) -> None:
        self._requests.put(None)
        with suppress(TimeoutError):
            self._writer.join(timeout=self._remaining())

    def close(self) -> bool:
        self._closed.set()
        self._requests.put(None)
        deadline = time.monotonic() + _THREAD_EXIT_TIMEOUT
        for thread in (self._reader, self._writer):
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        return not (self._reader.is_alive() or self._writer.is_alive())
