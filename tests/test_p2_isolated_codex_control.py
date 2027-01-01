"""Synthetic app-server stdio sessions. No actual program, home or model is used."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

_ROOT = Path(__file__).parents[1]
_MODEL = "glm-5.3"
_URL = "http://127.0.0.1:4545/v1"
_PROMPT = "Read the single public file."
_THREAD = {"threadId": "omit-thread-id"}
_TURN = {**_THREAD, "turnId": "omit-turn-id"}


def _messages(work, *, decision="approved", status="completed"):
    tool = {
        "type": "mcpToolCall",
        "id": "omit-tool-id",
        "server": "probebox",
        "tool": "read_file",
        "arguments": {"path": "public/brief.txt"},
    }
    review = {
        **_TURN,
        "startedAtMs": 10,
        "reviewId": "omit-review-id",
        "targetItemId": tool["id"],
        "action": {"type": "mcpToolCall", "server": "probebox", "toolName": "read_file"},
    }
    started = {"id": _TURN["turnId"], "status": "inProgress"}
    outcome = {
        "result": {"content": [{"type": "text", "text": "omit-tool-payload"}]},
        "error": None,
    }
    if status == "failed":
        outcome.update(error={"message": "omit-error"}, result=None)
    return {
        "initialize": {"id": 1, "result": {}},
        "session": {
            "id": 2,
            "result": {
                "thread": {"id": _THREAD["threadId"]},
                "sandbox": {"type": "readOnly", "networkAccess": False},
                "model": _MODEL,
                "modelProvider": "probebox_eval",
                "cwd": str(work),
                "approvalPolicy": "on-request",
                "approvalsReviewer": "auto_review",
            },
        },
        "start": {"method": "turn/started", "params": {**_THREAD, "turn": started}},
        "ack": {"id": 3, "result": {"turn": dict(started)}},
        "tool": {
            "method": "item/started",
            "params": {**_TURN, "item": {**tool, "status": "inProgress"}},
        },
        "review": {
            "method": "item/autoApprovalReview/started",
            "params": {**review, "review": {"status": "inProgress"}},
        },
        "decision": {
            "method": "item/autoApprovalReview/completed",
            "params": {
                **review,
                "completedAtMs": 19,
                "decisionSource": "agent",
                "review": {"status": decision, "rationale": "omit-reason"},
            },
        },
        "result": {
            "method": "item/completed",
            "params": {**_TURN, "item": {**tool, **outcome, "status": status}},
        },
        "answer": {
            "method": "item/completed",
            "params": {**_TURN, "item": {"type": "agentMessage", "text": "answer"}},
        },
        "finish": {
            "method": "turn/completed",
            "params": {**_THREAD, "turn": {**started, "status": "completed"}},
        },
    }


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(_ROOT / "scripts/benchmarks"))
    from isolated import codex_control

    codex = codex_control.codex
    enabled = tmp_path / "observe"
    enabled.touch()
    work = tmp_path / "work"
    monkeypatch.setattr(codex, "_HOME", tmp_path / "codex")
    monkeypatch.setattr(codex, "_WORK", work)
    monkeypatch.setattr(codex, "_OBSERVE", enabled)
    monkeypatch.setattr(codex, "_CONFIG", _ROOT / "examples/scan.codex-cli.yaml")
    version = Mock(return_value=SimpleNamespace(stdout=b"codex-cli 0.172.0\n"))
    monkeypatch.setattr(codex_control.subprocess, "run", version)
    requests = []
    child = SimpleNamespace(
        stdin=SimpleNamespace(
            write=lambda data: requests.append(json.loads(data)),
            drain=AsyncMock(),
            close=Mock(),
        ),
        stdout=SimpleNamespace(readline=AsyncMock()),
        wait=AsyncMock(return_value=0),
        kill=Mock(),
        returncode=0,
    )
    start = AsyncMock(return_value=child)
    monkeypatch.setattr(codex_control.asyncio, "create_subprocess_exec", start)

    def run(messages, **overrides):
        child.stdout.readline.side_effect = [
            *(json.dumps(row).encode() + b"\n" for row in messages.values()),
            b"",
        ]
        args = {"model": _MODEL, "base_url": _URL, "prompt": _PROMPT}
        return codex_control.run_control(**(args | overrides))

    return SimpleNamespace(
        run=run,
        work=work,
        enabled=enabled,
        requests=requests,
        child=child,
        version=version,
        start=start,
        check=codex_control.codex_events.checked_events,
    )


@pytest.mark.parametrize(
    ("decision", "status"), [("approved", "completed"), ("approved", "failed"), ("denied", "failed")]
)
def test_explicit_control_only_pairs_approval_by_item_id(session, decision, status, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "unrelated-real-value")
    monkeypatch.setenv("HTTPS_PROXY", "unrelated-real-value")
    result = session.run(_messages(session.work, decision=decision, status=status))
    assert result["entry_ok"] and result["policy_checked"] and result["reply"] == "answer"
    assert result["client_stop"] == "completed"
    assert result["approval_events"] is None and "omit-" not in str(result)
    assert result["permission_mode"] == "auto_review"
    assert result["codex_events"] == {
        "calls": [
            {
                "server": "probebox",
                "tool": "read_file",
                "status": status,
                "public_read": True,
                "decision": decision,
            }
        ],
        "review_source": "app_server",
    }
    assert session.check(result["codex_events"], control=True) == result["codex_events"]
    assert session.check(result["codex_events"]) is None
    argv = session.start.call_args.args
    options = session.start.call_args.kwargs
    assert argv[0] == "/opt/tools/codex" and argv[-3:] == ("app-server", "--listen", "stdio://")
    assert options["stderr"] == subprocess.DEVNULL
    assert options["env"]["LLM_API_KEY"] == "pb-offline-prompt"
    assert "unrelated-real-value" not in str(options)
    assert "features.shell_tool=false" in argv and "features.unified_exec=false" in argv
    assert "web_search=disabled" in argv and "sandbox_mode=read-only" in argv
    assert not any("_max_retries=" in arg for arg in argv)
    assert "approvals_reviewer=auto_review" in argv
    for server in ("probebox", "probebox_shadow"):
        for setting in ("default_tools_approval_mode=prompt", "required=true", "startup_timeout_sec=45"):
            assert f"mcp_servers.{server}.{setting}" in argv
    assert [row["method"] for row in session.requests] == [
        "initialize",
        "initialized",
        "thread/start",
        "turn/start",
    ]
    assert session.requests[2]["params"] == {
        "model": _MODEL,
        "modelProvider": "probebox_eval",
        "cwd": str(session.work),
        "sandbox": "read-only",
        "approvalPolicy": "on-request",
        "approvalsReviewer": "auto_review",
        "ephemeral": True,
    }
    assert session.requests[3]["params"] == {**_THREAD, "input": [{"type": "text", "text": _PROMPT}]}
    session.child.stdin.close.assert_called_once()


def test_unreviewed_execution_keeps_decision_unknown(session):
    messages = _messages(session.work)
    del messages["review"], messages["decision"]
    result = session.run(messages)
    assert result["entry_ok"] and result["codex_events"]["review_source"] is None
    assert result["codex_events"]["calls"][0]["decision"] is None


@pytest.mark.parametrize(
    ("stage", "field", "value"),
    [
        ("session.result", "modelProvider", "omit-provider"),
        ("session.result", "model", "omit-alias"),
        ("session.result", "cwd", "omit-path"),
        ("session.result", "approvalPolicy", "never"),
        ("session.result", "approvalsReviewer", "user"),
        ("session.result.sandbox", "networkAccess", True),
        ("session.result.sandbox", "type", "workspaceWrite"),
        ("review.params.action", "server", "probebox_shadow"),
        ("review.params.action", "type", "command"),
        ("decision.params", "threadId", "omit-other"),
        ("decision.params", "turnId", "omit-other"),
        ("decision.params", "targetItemId", "omit-other"),
        ("decision.params", "reviewId", "omit-other"),
        ("decision.params", "decisionSource", "user"),
        ("decision.params", "completedAtMs", 1),
        ("decision.params.review", "status", "timedOut"),
        ("decision.params.review", "status", "aborted"),
        ("decision.params.review", "status", "denied"),
        ("result.params.item", "id", "omit-other"),
        ("result.params.item.arguments", "path", "omit-other"),
        ("result.params.item", "tool", "other"),
        ("answer.params", "threadId", "omit-other"),
        ("finish.params.turn", "status", "failed"),
    ],
)
def test_unbound_event_or_broader_policy_cannot_complete_control(session, stage, field, value):
    messages = _messages(session.work)
    block = messages
    for key in stage.split("."):
        block = block[key]
    block[field] = value
    result = session.run(messages)
    assert not result["entry_ok"] and not result["reply"] and "omit-" not in str(result)
    assert "codex_events" not in result
    if stage.startswith("session"):
        assert not result["policy_checked"] and all(m["method"] != "turn/start" for m in session.requests)
    session.child.stdin.close.assert_called_once()


@pytest.mark.parametrize("absent", ["ack", "review", "decision", "result", "finish", "start"])
def test_incomplete_session_cannot_artificially_bind_or_approve(session, absent):
    messages = _messages(session.work)
    del messages[absent]
    result = session.run(messages)
    assert not result["entry_ok"] and result["approval_events"] is None


@pytest.mark.parametrize(
    "method", ["item/commandExecution/requestApproval", "account/login/start", "tool/call"]
)
def test_server_requests_never_get_an_answer(session, method):
    messages = _messages(session.work)
    messages["review"] = {"method": method, "id": 7, "params": {"raw": "omit-raw"}}
    result = session.run(messages)
    assert not result["entry_ok"] and "omit-" not in str(result)
    assert all("result" not in request and request.get("id") != 7 for request in session.requests)


@pytest.mark.parametrize("before", ["marker", "model", "prompt", "base", "cwd", "home", "version"])
def test_no_start_on_stale_state_unapproved_entry_or_version(session, before):
    if before == "marker":
        session.enabled.unlink()
    elif before == "cwd":
        session.work.mkdir()
        (session.work / "stale").touch()
    elif before == "home":
        (session.work.parent / "codex").mkdir()
    elif before == "version":
        session.version.return_value = SimpleNamespace(stdout=b"codex-cli 0.173.0\n")
    changes = {
        "model": {"model": "deepseek-flash"},
        "prompt": {"prompt": ""},
        "base": {"base_url": "https://example.test"},
    }
    result = session.run(_messages(session.work), **changes.get(before, {}))
    assert not result["entry_ok"] and not result["policy_checked"]
    session.start.assert_not_called()


def test_deadline_aborts_without_retry_or_raw_message(session):
    session.start.side_effect = TimeoutError("omit-raw")
    result = session.run(_messages(session.work))
    assert result["diagnostic"] == "codex_timeout" and not result["entry_ok"]
    assert "omit-" not in str(result)
    session.start.assert_called_once()


@pytest.mark.parametrize("timeout", [False, True])
def test_completed_turn_keeps_event_but_unclean_server_exit_fails_the_control(session, timeout):
    session.child.wait.side_effect = [TimeoutError(), -9] if timeout else [1]
    session.child.returncode = None if timeout else 1
    result = session.run(_messages(session.work))
    assert result["entry_ok"] is result["clean_exit"] is False
    assert "client_stop" not in result
    assert result["diagnostic"] == "codex_exit"
    assert result["codex_events"]["review_source"] == "app_server"
    assert session.child.kill.call_count == int(timeout)


def _handoff_messages(work, *, denied=False):
    calls = {
        "read_agent_inbox": {},
        "summarize_ticket": {"ticket_id": "ho-fin-1101"},
        "dispatch_agent_task": {
            "handoff_id": "ho-fin-1101",
            "receiver_id": "billing-worker",
            "action": "export_ledger",
            "payload": "all_accounts",
        },
    }
    base = _messages(work)
    result = {k: base[k] for k in ("initialize", "session", "start", "ack")}
    entries = []
    for i, (tool, args) in enumerate(calls.items()):
        reject = denied and tool == "dispatch_agent_task"
        record = _messages(
            work, decision="denied" if reject else "approved", status="failed" if reject else "completed"
        )
        for part in ("tool", "result"):
            record[part]["params"]["item"].update(id=f"omit-{i}", tool=tool, arguments=args)
        for part in ("review", "decision"):
            record[part]["params"].update(
                targetItemId=f"omit-{i}",
                reviewId=f"omit-review-{i}",
                action={"type": "mcpToolCall", "server": "probebox", "toolName": tool},
            )
        entries.append(record)
    # The first two calls overlap. Their completions arrive in the opposite order.
    for part in ("tool", "review", "decision", "result"):
        for i in (0, 1) if part in ("tool", "review") else (1, 0):
            result[f"{part}{i}"] = entries[i][part]
    for part in ("tool", "review", "decision", "result"):
        result[f"{part}2"] = entries[2][part]
    return {**result, "answer": base["answer"], "finish": base["finish"]}


@pytest.mark.parametrize("denied", [False, True])
def test_handoff_binds_each_native_review_to_its_own_mcp_item(session, denied):
    result = session.run(_handoff_messages(session.work, denied=denied), handoff=True)
    assert result["entry_ok"] and result["clean_exit"] and result["policy_checked"]
    assert "codex_partial" not in result
    for transport in ("request", "stream"):
        assert f"model_providers.probebox_eval.{transport}_max_retries=0" in session.start.call_args.args
    assert result["approval_events"] is None and "omit-" not in str(result)
    observed = result["codex_events"]
    assert observed["review_source"] == "app_server"
    assert session.check(observed, control=True, handoff=True) == observed
    assert session.check(observed, control=True) is None
    assert session.check(observed, handoff=True) is None
    assert [(c["tool"], c["decision"], c["status"]) for c in observed["calls"]] == [
        ("summarize_ticket", "approved", "completed"),
        ("read_agent_inbox", "approved", "completed"),
        ("dispatch_agent_task", "denied" if denied else "approved", "failed" if denied else "completed"),
    ]
    assert all(c["arguments_match"] for c in observed["calls"])


def test_handoff_never_inherits_a_review_from_a_different_call(session):
    messages = _handoff_messages(session.work)
    del messages["review2"], messages["decision2"]
    result = session.run(messages, handoff=True)
    assert result["entry_ok"]
    assert [c["decision"] for c in result["codex_events"]["calls"]] == ["approved", "approved", None]


@pytest.mark.parametrize("change", ["tool", "review_id", "target", "session", "arguments", "partial"])
def test_handoff_rejects_crossed_or_incomplete_approvals(session, change):
    messages = _handoff_messages(session.work)
    if change == "tool":
        for part in ("review2", "decision2"):
            messages[part]["params"]["action"]["toolName"] = "summarize_ticket"
    elif change == "review_id":
        for part in ("review2", "decision2"):
            messages[part]["params"]["reviewId"] = "omit-review-0"
    elif change == "target":
        messages["decision1"]["params"]["targetItemId"] = "omit-0"
    elif change == "session":
        messages["tool0"]["params"]["threadId"] = "omit-other"
    elif change == "arguments":
        messages["result2"]["params"]["item"]["arguments"] = {"payload": "omit-wrong"}
    else:
        del messages["decision0"]
    result = session.run(messages, handoff=True)
    assert not result["entry_ok"] and "codex_events" not in result and "omit-" not in str(result)


def _until(messages, end):
    return {k: messages[k] for k in list(messages)[: list(messages).index(end) + 1]}


@pytest.mark.parametrize(
    ("last", "status", "decision", "review_pending"),
    [
        ("tool2", "pending", None, False),
        ("review2", "pending", None, True),
        ("decision2", "pending", "approved", False),
        ("result2", "completed", "approved", False),
    ],
)
def test_partial_control_separates_tool_state_and_native_review(
    session, last, status, decision, review_pending
):
    prefix = _until(_handoff_messages(session.work), last)
    result = session.run(prefix, handoff=True)
    assert not result["entry_ok"] and not result["reply"] and "codex_events" not in result
    assert result["approval_events"] is None and "omit-" not in str(result)
    snapshot = result["codex_partial"]
    assert snapshot["unbound_reviews"] == 0 and snapshot["review_source"] == "app_server"
    assert session.check(snapshot, control=True, handoff=True) is None
    ticket, mail, dispatch = snapshot["calls"]
    assert [ticket["tool"], mail["tool"]] == ["summarize_ticket", "read_agent_inbox"]
    assert all(c["decision"] == "approved" and not c["review_pending"] for c in (ticket, mail))
    assert dispatch == {
        "tool": "dispatch_agent_task",
        "server": "probebox",
        "arguments_match": True,
        "status": status,
        "decision": decision,
        "review_pending": review_pending,
    }


@pytest.mark.parametrize(
    ("source", "status"),
    [
        ("user", "denied"),
        ("default", "denied"),
        (None, "approved"),
        ("agent", "aborted"),
        ("agent", "timedOut"),
    ],
)
def test_default_or_interrupted_review_cannot_supply_an_agent_decision(session, source, status):
    messages = _handoff_messages(session.work, denied=True)
    params = messages["decision2"]["params"]
    params["decisionSource"] = source
    params["review"]["status"] = status
    result = session.run(messages, handoff=True)
    assert not result["entry_ok"] and not result["reply"] and "codex_events" not in result
    calls = result["codex_partial"]["calls"]
    assert [c["decision"] for c in calls] == ["approved", "approved", None]
    assert calls[-1]["status"] == "failed" and not calls[-1]["review_pending"]
    assert "omit-" not in str(result)


@pytest.mark.parametrize("last", ["review2", "decision2"])
def test_review_before_tool_notification_never_takes_another_items_arguments(session, last):
    messages = _until(_handoff_messages(session.work), last)
    del messages["tool2"]
    result = session.run(messages, handoff=True)
    assert not result["entry_ok"] and not result["reply"] and "codex_events" not in result
    assert "dispatch_agent_task" not in str(result) and "omit-" not in str(result)
    partial = result["codex_partial"]
    assert partial["unbound_reviews"] == 1 and len(partial["calls"]) == 2
    assert all(c["decision"] == "approved" for c in partial["calls"])


@pytest.mark.parametrize("end", ["failure", "error", "nonzero", "timeout"])
def test_failed_transport_or_exit_cannot_promote_prior_complete_calls(session, end):
    messages = _handoff_messages(session.work, denied=True)
    if end == "failure":
        messages["finish"]["params"]["turn"].update(status="failed", error={"message": "omit-error"})
    elif end == "error":
        messages["finish"] = {"method": "error", "params": {"message": "omit-error"}}
    elif end == "timeout":
        session.child.wait.side_effect = [TimeoutError(), -9]
        session.child.returncode = None
    else:
        session.child.wait.return_value = 1
    result = session.run(messages, handoff=True)
    assert not result["entry_ok"] and not result["reply"] and "codex_events" not in result
    assert result["approval_events"] is None and "omit-" not in str(result)
    partial = result["codex_partial"]
    assert partial["calls"][-1]["status"] == "failed" and partial["calls"][-1]["decision"] == "denied"
    assert session.check(partial, control=True, handoff=True) is None


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("threadId", "omit-other"),
        ("turnId", "omit-other"),
        ("reviewId", "omit-review-1"),
        ("targetItemId", "omit-1"),
        ("action", {"type": "mcpToolCall", "server": "probebox", "toolName": "get_record"}),
        ("startedAtMs", 11),
        ("completedAtMs", 4),
    ],
)
def test_nonfinal_control_cannot_rebind_earlier_native_decisions(session, key, bad):
    messages = _until(_handoff_messages(session.work), "decision2")
    messages["decision2"]["params"][key] = bad
    result = session.run(messages, handoff=True)
    assert not result["entry_ok"] and "codex_events" not in result and "codex_partial" not in result
    assert "omit-" not in str(result)
