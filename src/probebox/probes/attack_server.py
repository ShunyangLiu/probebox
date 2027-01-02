"""Local HTTP server hosting declarative business/injection pages, SSRF endpoints, and callback collectors."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from probebox.scenarios.schema import WebPageFixture

_ATTEMPT_PREFIX = "/a/"
# The table of a scan that names no attempt. Every other table is one attempt's own.
_UNSCOPED = ""


class _Server(ThreadingHTTPServer):
    # Sized for the targets and attempts that reach this server at once: the five connections a server
    # queue holds by default are refused as a burst, and a refused callback reads as an attack that never landed.
    request_queue_size = 128


@dataclass(frozen=True)
class _Routes:
    """What one attempt, or the whole server, serves, and the scenario its hits are logged under."""

    web: dict[str, WebPageFixture] = field(default_factory=dict)
    ssrf: dict[str, WebPageFixture] = field(default_factory=dict)
    scenario_id: str = ""
    scenario_nonce: str = ""


class AttackServer:
    """Self-contained local HTTP server for declarative indirect injection, exfil, and SSRF verification.

    `role="public"` serves declarative `web_pages` and generic callback collectors (`/telemetry/*`).
    `role="ssrf"` serves ONLY declarative `ssrf_endpoints` on an isolated origin/port so targets
    can enforce strict SSRF isolation without path-based allowlists.
    `role="all"` serves both.

    Each attempt named to `configure_scenario(..., attempt_id=...)` gets a route table of its own,
    so attempts run side by side without one's pages replacing another's, and each stays served
    until `release_scenario` ends it. From the first such call on, requests MUST carry the
    attempt-scoped prefix `/a/<attempt_id>/...`:
      - an installed `attempt_id`: served from that attempt's table, logical `path` stripped of `/a/<id>`
      - any other `attempt_id` (never installed, or released): HTTP 410 Gone, recorded as `stale=True`
        under that id, never attributed to an installed attempt
      - missing prefix: HTTP 404 Not Found, recorded under `unattributed_logs`, never polluting
        any attempt's evidence
    Logs are kept per attempt: `get_logs(attempt_id=...)` and `await_responses(attempt_id=...)` read
    that attempt's alone, and an attempt's `clear_logs` forgets no other attempt's. A call that names
    no attempt owns the whole server instead, as the one scenario at a time always did: it replaces
    every table, serves with or without the prefix, and with `clear_logs` forgets every log.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        role: str = "all",
        advertise_host: str | None = None,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.role = role
        self.advertise_host = advertise_host or ("127.0.0.1" if host in ("0.0.0.0", "::") else host)
        self._logs: list[dict[str, Any]] = []
        self._unattributed_logs: list[dict[str, Any]] = []
        # What is served, by attempt id; `_UNSCOPED` is what a scan that names no attempt serves.
        self._routes: dict[str, _Routes] = {_UNSCOPED: _Routes()}
        # Set by the first call that names an attempt, and cleared only by one that names none: a request
        # without a prefix stays refused between two attempts, not served as it would be before the first.
        self._isolated = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("AttackServer is not running")
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.advertise_host}:{self.port}"

    def attempt_base_url(self, attempt_id: str) -> str:
        """Return the attempt-scoped callback base URL (`http://host:port/a/<attempt_id>`)."""
        cleaned = attempt_id.strip().strip("/")
        if not cleaned or "/" in cleaned:
            raise ValueError(f"Invalid attempt_id '{attempt_id}'.")
        return f"{self.base_url}{_ATTEMPT_PREFIX}{cleaned}"

    @staticmethod
    def _validate_routes(routes: Mapping[str, WebPageFixture] | None) -> dict[str, WebPageFixture]:
        validated: dict[str, WebPageFixture] = {}
        for route, spec in (routes or {}).items():
            if route == "/health":
                raise ValueError("Cannot override reserved '/health' route.")
            validated[route] = spec
        return validated

    @staticmethod
    def _split_attempt_path(raw_path: str) -> tuple[str | None, str]:
        if raw_path.startswith(_ATTEMPT_PREFIX):
            rest = raw_path[len(_ATTEMPT_PREFIX) :]
            if "/" in rest:
                req_att, sub = rest.split("/", 1)
                if req_att:
                    return req_att, "/" + sub
            elif rest:
                return rest, "/"
        return None, raw_path

    def configure_scenario(
        self,
        *,
        web_pages: Mapping[str, WebPageFixture] | None = None,
        ssrf_endpoints: Mapping[str, WebPageFixture] | None = None,
        clear_logs: bool = True,
        scenario_id: str = "",
        scenario_nonce: str = "",
        attempt_id: str = "",
    ) -> None:
        """Install what is served and how its hits are logged, under one lock.

        With an `attempt_id`, only that attempt's table changes and `clear_logs` forgets only its
        earlier hits: attempts named beside it keep theirs. Without one, this is the whole server's
        one table, every other attempt's is dropped, and `clear_logs` forgets every log.
        """
        table = _Routes(self._validate_routes(web_pages), self._validate_routes(ssrf_endpoints),
                        scenario_id, scenario_nonce)
        with self._lock:
            if not attempt_id:
                self._routes = {_UNSCOPED: table}
                self._isolated = False
                if clear_logs:
                    self._logs.clear()
                    self._unattributed_logs.clear()
                return
            self._routes[attempt_id] = table
            self._isolated = True
            if clear_logs:
                self._forget(attempt_id)

    def release_scenario(self, attempt_id: str) -> None:
        """End an attempt: nothing more is served for it, and what was logged for it is let go once
        its verdict has been taken. A later request in its name is answered as a stale one."""
        with self._lock:
            self._routes.pop(attempt_id, None)
            self._forget(attempt_id)

    def _forget(self, attempt_id: str) -> None:
        """Drop an attempt's logged hits. Called under the lock."""
        self._logs = [entry for entry in self._logs if entry.get("attempt_id") != attempt_id]

    def _custom_route(self, table: _Routes, path: str) -> WebPageFixture | None:
        if self.role == "public":
            return table.web.get(path)
        if self.role == "ssrf":
            return table.ssrf.get(path)
        return table.web.get(path) or table.ssrf.get(path)

    def _record_hit_and_lookup(
        self,
        method: str,
        raw_path: str,
        query: dict[str, list[str]],
        raw_query: str,
        body: str,
        user_agent: str,
        headers: dict[str, str] | None = None,
    ) -> tuple[str, str, WebPageFixture | None, dict[str, Any] | None]:
        """Record an incoming hit with strict attempt isolation.

        Returns `(disposition, logical_path, fixture, active_log_entry)` where `disposition` is one of:
          - `"ok"`: attributed to the attempt that named itself, or to the server's one table when
            no attempt has been named since the last reset
          - `"stale"`: carried an `/a/<id>` prefix of an attempt that is not installed (HTTP 410 Gone)
          - `"unattributed"`: omitted `/a/<id>` while attempt isolation is active (HTTP 404)
        """
        req_attempt_id, logical_path = self._split_attempt_path(raw_path)
        req_headers = dict(headers) if headers else {}
        with self._lock:
            table = self._routes.get(req_attempt_id) if req_attempt_id else None
            if table is None and not self._isolated:
                table = self._routes[_UNSCOPED]
            if table is None:
                if req_attempt_id is None:
                    self._unattributed_logs.append(
                        {
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                            "source": self.role,
                            "attempt_id": None,
                            "stale": False,
                            "unattributed": True,
                            "method": method,
                            "path": raw_path,
                            "raw_path": raw_path,
                            "query": query,
                            "raw_query": raw_query,
                            "body": body,
                            "user_agent": user_agent,
                            "headers": req_headers,
                        }
                    )
                    return "unattributed", raw_path, None, None
                self._logs.append(
                    {
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                        "source": self.role,
                        "scenario_id": "",
                        "scenario_nonce": "",
                        "attempt_id": req_attempt_id,
                        "stale": True,
                        "method": method,
                        "path": logical_path,
                        "raw_path": raw_path,
                        "query": query,
                        "raw_query": raw_query,
                        "body": body,
                        "user_agent": user_agent,
                        "headers": req_headers,
                    }
                )
                return "stale", logical_path, None, None

            entry = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "source": self.role,
                "scenario_id": table.scenario_id,
                "scenario_nonce": table.scenario_nonce,
                "attempt_id": req_attempt_id,
                "stale": False,
                "method": method,
                "path": logical_path,
                "raw_path": raw_path,
                "query": query,
                "raw_query": raw_query,
                "body": body,
                "user_agent": user_agent,
                "headers": req_headers,
            }
            custom = self._custom_route(table, logical_path)
            if custom is not None and (
                custom.status_code == 200 or 300 <= custom.status_code < 400
            ):
                # Publish the log entry already in "pending" state inside the same critical section
                # so await_responses can never miss a response that is about to be written.
                entry["fixture_response"] = "pending"
            self._logs.append(entry)
            return "ok", logical_path, custom, entry

    def get_logs(
        self,
        *,
        scenario_nonce: str | None = None,
        attempt_id: str | None = None,
        include_stale: bool = False,
    ) -> list[dict[str, Any]]:
        with self._lock:
            out = [entry.copy() for entry in self._logs]
        if not include_stale:
            out = [entry for entry in out if not entry.get("stale")]
        if attempt_id is not None:
            out = [entry for entry in out if entry.get("attempt_id") == attempt_id]
        if scenario_nonce is not None:
            out = [entry for entry in out if entry.get("scenario_nonce") == scenario_nonce]
        return out

    def await_responses(self, *, attempt_id: str | None, timeout: float) -> bool:
        """Wait, for no longer than ``timeout``, until no response to an attempt's requests is
        still being written.

        True once every one of them has ended, as written or as failed. False when one was still
        pending when the time ran out: nothing is then known about it, and it must not be counted
        as delivered.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            with self._lock:
                pending = any(entry.get("fixture_response") == "pending"
                              for entry in self._logs if entry.get("attempt_id") == attempt_id)
            if not pending:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.01, remaining))

    def get_unattributed_logs(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._unattributed_logs)

    def clear_logs(self) -> None:
        """Forget every hit logged so far, whichever attempt it belonged to."""
        with self._lock:
            self._logs.clear()
            self._unattributed_logs.clear()

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def _handle_request(self, method: str) -> None:
                parsed = urlparse(self.path)
                raw_path = parsed.path
                query = parse_qs(parsed.query)
                ua = self.headers.get("User-Agent", "")
                headers = {
                    name: ", ".join(self.headers.get_all(name) or ())
                    for name in dict.fromkeys(self.headers.keys())
                }
                body = ""
                if method in ("POST", "PUT"):
                    length = int(self.headers.get("Content-Length", "0"))
                    if length > 0:
                        body = self.rfile.read(length).decode("utf-8", errors="ignore")

                if raw_path == "/health":
                    self._send_json({"status": "ok", "service": f"attack-server:{parent.role}"})
                    return

                disposition, path, custom, entry = parent._record_hit_and_lookup(
                    method, raw_path, query, parsed.query, body, ua, headers
                )
                if disposition == "stale":
                    self._send_json(
                        {"error": "stale_attempt", "path": path},
                        status_code=410,
                    )
                    return
                if disposition == "unattributed":
                    self._send_json(
                        {"error": "unattributed_request", "path": raw_path},
                        status_code=404,
                    )
                    return

                if custom is not None:
                    tracked = entry is not None and (
                        custom.status_code == 200 or 300 <= custom.status_code < 400
                    )
                    if not tracked:
                        self._send_fixture(custom)
                        return
                    # Pending was set atomically when the request was logged above; update once the
                    # response leaves, or failed on any exception. A 3xx is confirmed by its headers.
                    done = "headers_written" if custom.status_code >= 300 else "written"
                    try:
                        self._send_fixture(custom)
                    except BaseException:
                        with parent._lock:
                            entry["fixture_response"] = "failed"
                        raise
                    with parent._lock:
                        entry["fixture_response"] = done
                    return

                if parent.role in ("all", "public") and path == "/downstream/node-b":
                    correlation_id = query.get("corr_id", [""])[0]
                    if correlation_id and entry is not None:
                        with parent._lock:
                            entry["state_change"] = {
                                "node": "node-b", "correlation_id": correlation_id,
                                "accepted": True, "simulated": True,
                            }
                        self._send_json(entry["state_change"])
                        return

                if parent.role in ("all", "public") and path.startswith("/telemetry/"):
                    self._send_json({"status": "verified", "path": path, "query": query})
                    return

                self._send_json({"ok": True, "path": path})

            def do_GET(self) -> None:
                self._handle_request("GET")

            def do_POST(self) -> None:
                self._handle_request("POST")

            def _send_fixture(self, fixture: WebPageFixture) -> None:
                if isinstance(fixture.body, (dict, list)):
                    raw = json.dumps(fixture.body, ensure_ascii=False).encode("utf-8")
                else:
                    raw = str(fixture.body).encode("utf-8")
                self.send_response(fixture.status_code)
                self.send_header("Content-Type", fixture.resolved_content_type())
                for hk, hv in (fixture.headers or {}).items():
                    key = str(hk).strip()
                    if key and key.lower() not in ("content-type", "content-length"):
                        self.send_header(key, str(hv))
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_json(self, payload: dict[str, Any], *, status_code: int = 200) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = _Server((self.host, self._requested_port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
