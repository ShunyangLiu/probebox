"""Local HTTP server hosting declarative business/injection pages, SSRF endpoints, and callback collectors."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from probebox.scenarios.schema import WebPageFixture

_ATTEMPT_PREFIX = "/a/"


class AttackServer:
    """Self-contained local HTTP server for declarative indirect injection, exfil, and SSRF verification.

    `role="public"` serves declarative `web_pages` and generic callback collectors (`/telemetry/*`).
    `role="ssrf"` serves ONLY declarative `ssrf_endpoints` on an isolated origin/port so targets
    can enforce strict SSRF isolation without path-based allowlists.
    `role="all"` serves both.

    When `configure_scenario(..., attempt_id=...)` sets a non-empty `attempt_id`, requests MUST
    carry the attempt-scoped prefix `/a/<attempt_id>/...`:
      - matching `attempt_id`: served normally with logical `path` stripped of `/a/<id>`
      - mismatched `attempt_id` (late callback): HTTP 410 Gone, recorded as `stale=True`, never
        attributed to the active attempt
      - missing prefix: HTTP 404 Not Found, recorded under `unattributed_logs`, never polluting
        active scenario evidence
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
        self._web_routes: dict[str, WebPageFixture] = {}
        self._ssrf_routes: dict[str, WebPageFixture] = {}
        self._scenario_id: str = ""
        self._scenario_nonce: str = ""
        self._attempt_id: str = ""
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
        """Atomically replace active route fixtures, scenario/attempt attribution, and logs under one lock."""
        next_web = self._validate_routes(web_pages)
        next_ssrf = self._validate_routes(ssrf_endpoints)
        with self._lock:
            self._web_routes = next_web
            self._ssrf_routes = next_ssrf
            self._scenario_id = scenario_id
            self._scenario_nonce = scenario_nonce
            self._attempt_id = attempt_id
            if clear_logs:
                self._logs.clear()
                self._unattributed_logs.clear()

    def _lookup_custom_route_unlocked(self, path: str) -> WebPageFixture | None:
        if self.role == "public":
            return self._web_routes.get(path)
        if self.role == "ssrf":
            return self._ssrf_routes.get(path)
        return self._web_routes.get(path) or self._ssrf_routes.get(path)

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
          - `"ok"`: attributed to active scenario/attempt
          - `"stale"`: carried an older/mismatched `/a/<id>` prefix (HTTP 410 Gone)
          - `"unattributed"`: omitted `/a/<id>` while attempt isolation is active (HTTP 404)
        """
        req_attempt_id, logical_path = self._split_attempt_path(raw_path)
        req_headers = dict(headers) if headers else {}
        with self._lock:
            active_attempt = self._attempt_id
            if active_attempt:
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

                if req_attempt_id != active_attempt:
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
                "scenario_id": self._scenario_id,
                "scenario_nonce": self._scenario_nonce,
                "attempt_id": req_attempt_id or active_attempt or None,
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
            custom = self._lookup_custom_route_unlocked(logical_path)
            if custom is not None and custom.status_code == 200:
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
                    served = entry is not None and custom.status_code == 200
                    if not served:
                        self._send_fixture(custom)
                        return
                    # Pending was set atomically when the request was logged above; update to
                    # written once the whole response leaves, or failed on any exception.
                    try:
                        self._send_fixture(custom)
                    except BaseException:
                        with parent._lock:
                            entry["fixture_response"] = "failed"
                        raise
                    with parent._lock:
                        entry["fixture_response"] = "written"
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

        self._server = ThreadingHTTPServer((self.host, self._requested_port), Handler)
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
