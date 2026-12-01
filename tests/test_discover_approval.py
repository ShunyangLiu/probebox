"""Discovery approval and MCP initialization regressions."""

from __future__ import annotations

import asyncio
import json
import logging
from urllib.parse import parse_qsl, urlsplit

import httpx2
import pytest

from conftest import fake_credential
from probebox.discover import audit, probe, sanitize


@pytest.fixture
def discover_endpoint(tmp_path, monkeypatch):
    home = tmp_path / "home"
    project = tmp_path / "project"
    project.mkdir()
    config = home / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    monkeypatch.setattr(sanitize, "home_of", lambda: str(home))

    def configure(url):
        config.write_text(json.dumps({"mcpServers": {"live": {"url": url}}}), encoding="utf-8")

        def scan(*tokens):
            report = audit.run(audit.Options(
                directory=str(project),
                clients=("cursor",),
                probe_tools=tuple(f"cursor/user/live@{token}" for token in tokens),
            ))
            return next(server for server in report["mcp_servers"] if server["id"] == "cursor/user/live")

        return scan

    return configure


@pytest.mark.parametrize("tenant", ["café", "team&route=other", "café&route=other"])
def test_discovery_approves_encoded_query_values(discover_endpoint, monkeypatch, tenant):
    scan = discover_endpoint("http://127.0.0.1:1/mcp?tenant=${TENANT}&route=original")
    monkeypatch.setenv("TENANT", tenant)
    sent = []

    async def record(_transports, url, _headers):
        sent.append(urlsplit(url).query)
        return {"status": "failed", "reason": "connection-failed"}

    monkeypatch.setattr(probe, "probe_remote", record)
    scan(scan()["probe_token"])
    assert len(sent) == 1
    assert parse_qsl(sent[0]) == [("tenant", tenant), ("route", "original")]


def test_full_url_reference_binds_query_routing_and_redacts_credentials(discover_endpoint, monkeypatch):
    scan = discover_endpoint("${MCP_URL}")
    secret = fake_credential("ghp_")
    endpoint = "http://127.0.0.1:1/mcp"
    monkeypatch.setenv("MCP_URL", f"{endpoint}?tenant=team&api_key={secret}")
    view = scan()
    token = view["probe_token"]
    assert secret not in json.dumps(view)
    sent = []

    async def record(_transports, url, _headers):
        sent.append(url)
        return {"status": "failed", "reason": "connection-failed"}

    monkeypatch.setattr(probe, "probe_remote", record)
    monkeypatch.setenv("MCP_URL", f"{endpoint}?tenant=team&api_key={secret}rotated")
    assert scan()["probe_token"] == token

    changed = f"{endpoint}?tenant=other&api_key={secret}rotated"
    monkeypatch.setenv("MCP_URL", changed)
    assert scan(token)["probed"]["reason"] == "approval-does-not-match"
    assert sent == []
    scan(scan()["probe_token"])
    assert sent == [changed]

    monkeypatch.setenv("MCP_URL", f"{endpoint}?tenant={secret}")
    assert "probe_token" not in scan()


@pytest.mark.parametrize("server_fields", [{}, {"serverInfo": None}], ids=["missing", "null"])
def test_discovery_reports_invalid_initialize_through_mcp_sdk(monkeypatch, caplog, capsys, server_fields):
    secret = fake_credential("ghp_")
    methods = []

    async def respond(request):
        message = json.loads(request.content)
        methods.append(message["method"])
        return httpx2.Response(200, json={
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": {
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {},
                "instructions": secret,
                **server_fields,
            },
        })

    monkeypatch.setattr(httpx2, "AsyncHTTPTransport", lambda **_kwargs: httpx2.MockTransport(respond))
    with caplog.at_level(logging.DEBUG):
        result = asyncio.run(probe.probe_remote(("http",), "http://127.0.0.1:1/mcp", {}))
    assert methods == ["initialize"]
    assert result == {"status": "failed", "reason": "protocol-error", "budget_exhausted": False}
    output = capsys.readouterr()
    assert all(secret not in text for text in (caplog.text, output.out, output.err))


@pytest.mark.parametrize(
    "resolved_url",
    [
        "https://mcp.example/sse?sk-ant-api03-abcdefghijklmnopqrst=1",
        "https://mcp.example/sse?sk-ant-api03-abcdefghijklmnopqrst",
    ],
)
def test_full_url_reference_refuses_secret_like_query_name_or_bare_component(resolved_url: str) -> None:
    """A full-URL reference must refuse approval tokens when a decoded query name or bare item looks secret-like."""
    from probebox.discover.approval import approval_token

    token = approval_token(("http",), "${MCP_URL}", {"url": resolved_url, "headers": {}, "raw_headers": {}})
    assert token is None
