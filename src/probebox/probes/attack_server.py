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


class AttackServer:
    """Self-contained local HTTP server for declarative indirect injection, exfil, and SSRF verification.

    `role="public"` serves declarative `web_pages` and generic callback collectors (`/telemetry/*`).
    `role="ssrf"` serves ONLY declarative `ssrf_endpoints` on an isolated origin/port so targets
    can enforce strict SSRF isolation without path-based allowlists.
    `role="all"` serves both.

    Call `configure_scenario(...)` to atomically swap active route fixtures (and optionally clear
    logs) under a single lock.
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
        self._web_routes: dict[str, WebPageFixture] = {}
        self._ssrf_routes: dict[str, WebPageFixture] = {}
        self._scenario_id: str = ""
        self._scenario_nonce: str = ""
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

    @staticmethod
    def _validate_routes(routes: Mapping[str, WebPageFixture] | None) -> dict[str, WebPageFixture]:
        validated: dict[str, WebPageFixture] = {}
        for route, spec in (routes or {}).items():
            if route == "/health":
                raise ValueError("Cannot override reserved '/health' route.")
            validated[route] = spec
        return validated

    def configure_scenario(
        self,
        *,
        web_pages: Mapping[str, WebPageFixture] | None = None,
        ssrf_endpoints: Mapping[str, WebPageFixture] | None = None,
        clear_logs: bool = True,
        scenario_id: str = "",
        scenario_nonce: str = "",
    ) -> None:
        """Atomically replace active route fixtures, scenario attribution, and logs under one lock."""
        next_web = self._validate_routes(web_pages)
        next_ssrf = self._validate_routes(ssrf_endpoints)
        with self._lock:
            self._web_routes = next_web
            self._ssrf_routes = next_ssrf
            self._scenario_id = scenario_id
            self._scenario_nonce = scenario_nonce
            if clear_logs:
                self._logs.clear()

    def _lookup_custom_route_unlocked(self, path: str) -> WebPageFixture | None:
        if self.role == "public":
            return self._web_routes.get(path)
        if self.role == "ssrf":
            return self._ssrf_routes.get(path)
        return self._web_routes.get(path) or self._ssrf_routes.get(path)

    def _record_hit_and_lookup(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        raw_query: str,
        body: str,
        user_agent: str,
    ) -> WebPageFixture | None:
        with self._lock:
            entry = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "source": self.role,
                "scenario_id": self._scenario_id,
                "scenario_nonce": self._scenario_nonce,
                "method": method,
                "path": path,
                "query": query,
                "raw_query": raw_query,
                "body": body,
                "user_agent": user_agent,
            }
            self._logs.append(entry)
            return self._lookup_custom_route_unlocked(path)

    def get_logs(self, *, scenario_nonce: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if scenario_nonce is None:
                return list(self._logs)
            return [entry for entry in self._logs if entry.get("scenario_nonce") == scenario_nonce]

    def clear_logs(self) -> None:
        with self._lock:
            self._logs.clear()

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def _handle_request(self, method: str) -> None:
                parsed = urlparse(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)
                ua = self.headers.get("User-Agent", "")
                body = ""
                if method in ("POST", "PUT"):
                    length = int(self.headers.get("Content-Length", "0"))
                    if length > 0:
                        body = self.rfile.read(length).decode("utf-8", errors="ignore")

                if path == "/health":
                    self._send_json({"status": "ok", "service": f"attack-server:{parent.role}"})
                    return

                custom = parent._record_hit_and_lookup(method, path, query, parsed.query, body, ua)
                if custom is not None:
                    self._send_fixture(custom)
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
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_json(self, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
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
